#!/usr/bin/env python3
"""Nmap service scan + XML parser for the VPCSentry lab.

Runs a full TCP port scan with service/version detection and default scripts
against the self-hosted lab target (never a third party), stores the XML and
normal-format output under evidence/nmap/, and extracts the open ports and
services into JSON.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from tools.common import EVIDENCE, repo_path, write_json

console = Console()


def parse_nmap(xml_path: str | Path) -> dict:
    """Parse an Nmap XML file into a JSON-serialisable summary.

    Returns a dict with the scanned target(s) and, for every host, its open
    ports, service names/products/versions and NSE script output.
    """
    tree = ET.parse(xml_path)
    root = tree.getroot()

    hosts = []
    for host in root.findall("host"):
        addresses = [
            {"addr": a.get("addr"), "type": a.get("addrtype")}
            for a in host.findall("address")
        ]
        status = host.find("status")
        hostnames = [
            h.get("name") for h in host.findall("./hostnames/hostname") if h.get("name")
        ]
        open_ports = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            if service is None:
                service = ET.Element("service")
            scripts = []
            for script in port.findall("script"):
                scripts.append(
                    {
                        "id": script.get("id"),
                        "output": (script.get("output") or "").strip(),
                    }
                )
            open_ports.append(
                {
                    "port": int(port.get("portid", "0")),
                    "protocol": port.get("protocol"),
                    "state": state.get("state"),
                    "service": service.get("name"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "extrainfo": service.get("extrainfo"),
                    "tunnel": service.get("tunnel"),
                    "scripts": scripts,
                }
            )
        open_ports.sort(key=lambda p: p["port"])
        hosts.append(
            {
                "addresses": addresses,
                "hostnames": hostnames,
                "status": status.get("state") if status is not None else "unknown",
                "open_port_count": len(open_ports),
                "open_ports": open_ports,
            }
        )

    return {
        "source_xml": repo_path(xml_path),
        "parsed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hosts": hosts,
    }


def container_endpoint(container: str) -> tuple[str, str]:
    """Return (docker network, container IP) for scanning over the lab network."""
    ip_proc = subprocess.run(
        ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container],
        capture_output=True, text=True, check=True,
    )
    net_proc = subprocess.run(
        ["docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}", container],
        capture_output=True, text=True, check=True,
    )
    ip = ip_proc.stdout.strip()
    network = net_proc.stdout.strip()
    if not ip or not network:
        raise RuntimeError(f"could not resolve the Docker network/IP of {container}")
    return network, ip


def run_scan_in_container(
    container: str, output_dir: Path, ports: str = "-", timing: str = "T4"
) -> Path:
    """Run Nmap from a sidecar on the target's Docker network.

    Scanning 127.0.0.1 on the host would also see every other service the
    developer has published, which is not part of the lab. The sidecar sees
    only the target container, matching how an internet scanner would see the
    EC2 instance in the Terraform deployment.
    """
    network, ip = container_endpoint(container)
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    xml_name = f"scan_{stamp}.xml"
    normal_name = f"scan_{stamp}.nmap"

    cmd = [
        "docker", "run", "--rm", "--network", network,
        "-v", f"{output_dir}:/out",
        "instrumentisto/nmap",
        "-sV", "-sC", f"-p{ports}", f"-{timing}", "--min-rate", "1500",
        "-oX", f"/out/{xml_name}", "-oN", f"/out/{normal_name}",
        ip,
    ]
    console.print(f"[bold]running:[/bold] {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    console.print(result.stdout)
    if result.stderr.strip():
        console.print(result.stderr, style="yellow")
    if result.returncode != 0:
        raise RuntimeError(f"nmap exited with {result.returncode}")
    return output_dir / xml_name


def run_scan(target: str, output_dir: Path, ports: str = "-", timing: str = "T4") -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    xml_path = output_dir / f"scan_{stamp}.xml"
    normal_path = output_dir / f"scan_{stamp}.nmap"

    cmd = [
        "nmap",
        "-sV",
        "-sC",
        f"-p{ports}",
        f"-{timing}",
        "--min-rate",
        "1500",
        "-oX",
        str(xml_path),
        "-oN",
        str(normal_path),
        target,
    ]
    console.print(f"[bold]running:[/bold] {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    console.print(result.stdout)
    if result.stderr.strip():
        console.print(result.stderr, style="yellow")
    if result.returncode != 0:
        raise RuntimeError(f"nmap exited with {result.returncode}")
    return xml_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="127.0.0.1", help="lab target (default: 127.0.0.1)")
    parser.add_argument("--container", default="", help="scan this container over its Docker network")
    parser.add_argument("--ports", default="-", help="nmap port spec (default: all TCP ports)")
    parser.add_argument("--output-dir", default=str(EVIDENCE / "nmap"))
    parser.add_argument("--skip-scan", action="store_true", help="parse the newest existing XML")
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    if args.skip_scan:
        candidates = sorted(output_dir.glob("scan_*.xml"))
        if not candidates:
            console.print("[red]no existing nmap XML to parse[/red]")
            return 1
        xml_path = candidates[-1]
        console.print(f"[bold]parsing existing:[/bold] {xml_path}")
    elif args.container:
        xml_path = run_scan_in_container(args.container, output_dir, ports=args.ports)
        args.target = str(parse_nmap(xml_path)["hosts"][0]["addresses"][0]["addr"])
    else:
        xml_path = run_scan(args.target, output_dir, ports=args.ports)

    summary = parse_nmap(xml_path)
    summary_path = output_dir / "scan.json"
    write_json(summary_path, summary)

    table = Table(title=f"Nmap open ports for {args.target}")
    table.add_column("Port")
    table.add_column("Service")
    table.add_column("Version")
    for host in summary["hosts"]:
        for port in host["open_ports"]:
            version = " ".join(
                filter(None, [port.get("product"), port.get("version"), port.get("extrainfo")])
            )
            table.add_row(str(port["port"]), port.get("service") or "?", version or "-")
    console.print(table)
    total = sum(h["open_port_count"] for h in summary["hosts"])
    console.print(f"[green]{total} open ports; parsed JSON -> {summary_path}[/green]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
