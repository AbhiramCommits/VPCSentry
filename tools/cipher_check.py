#!/usr/bin/env python3
"""Enumerate the weak TLS configuration of the lab target.

Two independent sources of truth are combined:

1. ``openssl s_client`` handshakes for each legacy protocol version and weak
   cipher suite. The client runs inside the target container so it uses the
   same weak-cipher-capable OpenSSL build that nginx links against (modern
   host OpenSSL builds refuse to offer RC4 at all).
2. ``nmap --script ssl-enum-ciphers`` for an independent view of the accepted
   protocols and ciphers.

Results are written to evidence/tls_weakness.json.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table

from tools.common import EVIDENCE, write_json

console = Console()

PROTOCOLS = {"TLSv1.0": "-tls1", "TLSv1.1": "-tls1_1", "TLSv1.2": "-tls1_2"}
WEAK_CIPHERS = ["RC4-SHA", "DES-CBC3-SHA", "AES128-SHA", "AES256-SHA"]


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except FileNotFoundError as exc:
        return 127, str(exc)


def _openssl_prefix(container: str | None) -> list[str]:
    """Return the command prefix used to reach a weak-capable OpenSSL client."""
    if container and shutil.which("docker"):
        return ["docker", "exec", container, "/opt/openssl/bin/openssl"]
    return [shutil.which("openssl") or "openssl"]


def handshake(prefix: list[str], host: str, port: int, protocol_flag: str, cipher: str) -> dict:
    cmd = prefix + [
        "s_client",
        "-connect",
        f"{host}:{port}",
        protocol_flag,
        "-cipher",
        f"{cipher}:@SECLEVEL=0",
        "-brief",
    ]
    code, output = _run(cmd)
    proto = re.search(r"Protocol version:\s*(\S+)", output)
    negotiated = re.search(r"(?:Ciphersuite|Cipher is|Cipher):\s*(\S+)", output)
    verified = re.search(r"Verification:\s*(.+)", output)
    protocol = proto.group(1) if proto else None
    if protocol == "TLSv1":
        protocol = "TLSv1.0"
    return {
        "requested_cipher": cipher,
        "exit_code": code,
        "negotiated_protocol": protocol,
        "negotiated_cipher": negotiated.group(1) if negotiated else None,
        "verification": verified.group(1).strip() if verified else None,
        "raw": output.strip(),
    }


def parse_nmap_ciphers(text: str) -> dict:
    """Parse `nmap --script ssl-enum-ciphers` text into {protocol: {...}}."""
    protocols: dict[str, dict] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip().lstrip("|").lstrip("_").strip()
        match = re.match(r"(TLSv1\.[0-3]|SSLv[23]):", line)
        if match:
            current = match.group(1)
            protocols[current] = {"ciphers": [], "warnings": [], "cipher_preference": None}
            continue
        if current is None:
            continue
        if line.startswith("ciphers:"):
            continue
        cipher = re.match(r"(TLS_[A-Z0-9_]+)\s+\(rsa\s+\d+\)\s+-\s+([A-F])", line)
        if cipher:
            protocols[current]["ciphers"].append(
                {"name": cipher.group(1), "strength": cipher.group(2)}
            )
        elif line.startswith("cipher preference:"):
            protocols[current]["cipher_preference"] = line.split(":", 1)[1].strip()
        elif line.startswith("Forward Secrecy") or "not supported" in line:
            if line not in protocols[current]["warnings"]:
                protocols[current]["warnings"].append(line)
    return protocols


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--container", default="vpcsentry-target")
    parser.add_argument("--output", default=str(EVIDENCE / "tls_weakness.json"))
    args = parser.parse_args()

    container = args.container
    if not (shutil.which("docker") and subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container],
        capture_output=True, text=True,
    ).stdout.strip() == "true"):
        container = None
        console.print("[yellow]target container not running; using host OpenSSL (RC4/3DES may be refused)[/yellow]")

    prefix = _openssl_prefix(container)
    console.print(f"[bold]OpenSSL client:[/bold] {' '.join(prefix)}")

    handshakes = []
    for protocol, flag in PROTOCOLS.items():
        for cipher in WEAK_CIPHERS:
            result = handshake(prefix, "127.0.0.1" if container else args.target, args.port, flag, cipher)
            result["requested_protocol"] = protocol
            handshakes.append(result)
            status = (
                f"negotiated {result['negotiated_protocol']} {result['negotiated_cipher']}"
                if result["negotiated_cipher"]
                else "no handshake"
            )
            console.print(f"  {protocol:8} {cipher:16} -> {status}")

    negotiated = [
        h for h in handshakes if h["negotiated_cipher"] and h["negotiated_protocol"]
    ]

    # Independent nmap enumeration.
    nmap_text = ""
    if shutil.which("nmap"):
        code, nmap_text = _run(
            ["nmap", "-Pn", "-p", str(args.port), "--script", "ssl-enum-ciphers", args.target],
            timeout=180,
        )
        if code != 0:
            console.print(f"[yellow]nmap ssl-enum-ciphers exited {code}[/yellow]")
    nmap_protocols = parse_nmap_ciphers(nmap_text)

    protocols = sorted({h["negotiated_protocol"] for h in negotiated})
    ciphers = sorted({h["negotiated_cipher"] for h in negotiated})
    weakness = {
        "target": args.target,
        "port": args.port,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "client": prefix,
        "self_signed": any(
            "self signed" in (h.get("raw") or "").lower()
            or (h.get("verification") and "self signed" in h["verification"].lower())
            for h in handshakes
        ),
        "legacy_protocols_negotiated": protocols,
        "weak_ciphers_negotiated": ciphers,
        "tls10_enabled": "TLSv1.0" in protocols,
        "tls11_enabled": "TLSv1.1" in protocols,
        "rc4_negotiated": "RC4-SHA" in ciphers,
        "triple_des_negotiated": "DES-CBC3-SHA" in ciphers,
        "cbc_sha1_negotiated": any(c in ciphers for c in ("AES128-SHA", "AES256-SHA")),
        "forward_secrecy": False,
        "handshakes": handshakes,
        "nmap_ssl_enum_ciphers": nmap_protocols,
        "nmap_raw": nmap_text,
        "remediation": [
            "Restrict ssl_protocols to TLSv1.2 TLSv1.3.",
            "Use an AEAD cipher list (ECDHE+AESGCM:ECDHE+CHACHA20) with no RC4, 3DES or CBC-SHA1 suites.",
            "Terminate TLS on ACM/ALB with a managed certificate instead of nginx on the instance.",
            "Enable HSTS and redirect all HTTP to HTTPS.",
        ],
    }

    write_json(args.output, weakness)

    table = Table(title=f"Negotiated weak TLS on {args.target}:{args.port}")
    table.add_column("Requested")
    table.add_column("Cipher")
    table.add_column("Negotiated")
    for h in negotiated:
        table.add_row(h["requested_protocol"], h["requested_cipher"], f"{h['negotiated_protocol']} {h['negotiated_cipher']}")
    console.print(table)
    console.print(
        f"[green]legacy protocols: {', '.join(protocols) or 'none'}; "
        f"weak ciphers: {', '.join(ciphers) or 'none'} -> {args.output}[/green]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
