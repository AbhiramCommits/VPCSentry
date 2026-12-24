# VPCSentry risk assessment

Assessment of the self-hosted VPCSentry weak target (`target/docker-compose.yml`),
run from `tools/scan.py`, `tools/cipher_check.py` and `tools/exploit_admin.py`.
No third-party system was scanned or exploited.

Evidence:

- `evidence/nmap/scan_20261115T081306Z.xml` / `scan.json` — full TCP service scan
- `evidence/tls_weakness.json` — 12 legacy TLS handshakes plus Nmap cipher enumeration
- `evidence/exploit_admin.json` — before/after proof of unauthenticated read and state change

## Findings summary

| # | Finding | Pre-remediation CIA | CVSS-style base | Post-remediation CIA |
|---|---|---|---|---|
| 1 | Intentionally open security group (22/8080/8443 to 0.0.0.0/0) | C:High I:High A:High | 9.8 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | C:None I:None A:None |
| 2 | Weak TLS: TLSv1.0/1.1 with RC4, 3DES and CBC-SHA1 suites, self-signed certificate | C:High I:High A:Low | 7.4 (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`) | C:None I:None A:None |
| 3 | Unauthenticated `/admin`: 25 records + API key/token disclosed; unauthenticated state change | C:High I:High A:Medium | 9.4 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`) | C:None I:None A:None |

Ratings use the CVSS v3.1 qualitative bands (None / Low / Medium / High),
justified by the evidence below.

## 1. Open security group and internet-exposed services

**Evidence.** Nmap found four open TCP ports on the lab workload:

| Port | Service | Version |
|---:|---|---|
| 22 | SSH | OpenSSH 8.6 (protocol 2.0) |
| 8080 | HTTP | Python http.server (admin API) |
| 8443 | HTTPS | nginx 1.24.0, weak TLS |
| 9443 | HTTPS | nginx 1.24.0, strong reference endpoint |

The assessed design allows 22, 8080 and 8443 from `0.0.0.0/0`. The Terraform
in this repo no longer does: it accepts one address, set in `allowed_cidr`.

**Why the CIA ratings are High.** Exposure does not by itself break a control,
but in this architecture it exposes three weak services simultaneously: SSH
with password authentication, an unauthenticated admin API, and a legacy TLS
listener. Any internet host can reach all three, so the reachable attack
surface is High for confidentiality, integrity and availability.

**Remediation.** Remove all three `0.0.0.0/0` ingress rules. Terminate TLS on
an ALB/ACM (TLS 1.2+), place the admin API behind an authenticating proxy or
private subnet, and reach SSH only through a bastion/SSM Session Manager.
After remediation the group exposes no public ingress, so all three ratings
drop to None for the assessed paths.

## 2. Weak TLS configuration

**Evidence.** `openssl s_client` negotiated **every** legacy protocol/cipher
combination tested, and Nmap independently confirmed the same suites:

| Protocol | Negotiated weak suites |
|---|---|
| TLSv1.0 | `RC4-SHA`, `DES-CBC3-SHA`, `AES128-SHA`, `AES256-SHA` |
| TLSv1.1 | `RC4-SHA`, `DES-CBC3-SHA`, `AES128-SHA`, `AES256-SHA` |
| TLSv1.2 | `RC4-SHA`, `DES-CBC3-SHA`, `AES128-SHA`, `AES256-SHA` |

The certificate is self-signed (`CN=vpcsentry-lab.local`), and Nmap reports no
forward secrecy for any accepted cipher.

**Justification.**
- **Confidentiality: High.** RC4 is cryptographically broken (RFC 7465) and
  3DES is deprecated (NIST SP 800-131A). Both permit practical recovery of
  plaintext from captured sessions. CBC-mode SHA1 suites are exposed to
  Lucky13/BEAST-class attacks, and RSA key exchange gives no forward secrecy.
- **Integrity: High.** The same weaknesses allow modification/recovery attacks
  on session data; downgrade to TLS 1.0 is accepted by the server.
- **Availability: Low.** Legacy TLS has no direct outage primitive, but the
  protocol surface increases the chance of resource-exhaustion handshake abuse.
- **CVSS-style:** 7.4, because the cryptographic attacks require a
  man-in-the-middle position (`AC:H`), but no credentials or user interaction.

**Remediation.** `ssl_protocols TLSv1.2 TLSv1.3;` and an AEAD-only list
(`ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5`), as already configured on the
:9443 reference endpoint. Use ACM-managed certificates, enable HSTS, and add a
CI policy check (e.g. `nmap --script ssl-enum-ciphers` must report only TLS
1.2+ AEAD suites). Post-remediation these specific findings are None/None/None.

## 3. Unauthenticated `/admin` endpoint

**Evidence.** `tools/exploit_admin.py` sent requests without any
`Authorization` header:

- `GET /admin` → HTTP 200 with **25 synthetic customer records**, the service
  API key (`AKIA-VPCSENTRY-LAB-ONLY`) and the live admin token.
- `GET /admin/status` before: `state=operational`, token
  `vpcsentry-admin-7f3c9a1e`.
- `POST /admin/purge-cache` (no credentials) → HTTP 200; state became
  `degraded` and the token rotated to `vpcsentry-admin-rotated-1`.
- The lab-only `/admin/restore` reset the target after evidence capture.

**Justification.**
- **Confidentiality: High.** Synthetic PII plus a service credential and admin
  token are disclosed to any unauthenticated client (`C:H`).
- **Integrity: High.** The unauthenticated POST rotates the admin token and
  changes service state (`I:H`).
- **Availability: Medium.** The purge degrades the service and invalidates the
  legitimate token, but a restart/restore recovers it (`A:L` in CVSS terms,
  rated Medium operationally because token invalidation disrupts admin work).
- **CVSS-style:** 9.4 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`).

**Remediation.** Require authentication and authorization on every `/admin*`
route (session or signed token), enforce least privilege for the admin role,
rate-limit and log access, and remove secrets from API responses. Add an
authorization test to the service's test suite. After remediation the
unauthenticated path is None/None/None.

## Related weakness: SSH password authentication

Port 22 is published with password authentication enabled for the documented
lab account (`lab` / `labpass`). This is tracked as part of Finding 1 and
provides a credential-brute-force path. Remediation: key-only authentication,
no public ingress, and fail2ban/GuardDuty-style alerting.

## Exploit references

The runnable exploit is `tools/exploit_admin.py` (pure Python, so CI can run
it). Metasploit equivalents, documented for context and **not executed**:

- `auxiliary/scanner/http/http_version` — service fingerprinting
- `auxiliary/scanner/http/dir_scanner` — admin path discovery
- A custom auxiliary module would reproduce the unauthenticated GET/POST
  sequence; the deterministic evidence in `evidence/exploit_admin.json` is
  generated by the Python PoC instead.

All testing is confined to the container started by `make lab-up`. See
`SECURITY.md`.
