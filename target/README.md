# VPCSentry weak target lab

This directory builds the deliberately insecure workload that VPCSentry
assesses. It is safe to run locally: every service is bound to this Docker
network and every dataset is synthetic.

## What runs

| Port (host) | Port (container) | Service | Intentional weakness |
|---|---|---|---|
| 8443 | 8443 | nginx TLS | TLSv1.0/1.1 enabled; RC4-SHA, 3DES, CBC-only suites (`@SECLEVEL=0`); self-signed certificate; no HSTS |
| 8080 | 8080 | Python admin API | `/admin` returns 25 customer records, a live API key and admin token with **no authentication**; `/admin/purge-cache` performs an unauthenticated state change |
| 2222 | 22 | OpenSSH | Password authentication enabled with a weak, documented credential (`lab` / `labpass`) |
| 9443 | 9443 | nginx TLS reference | Strong TLS 1.2/1.3, AEAD-only. Present as the "remediated" comparison so the benign baseline can be shown to produce no legacy-TLS alerts |

## Weaknesses, by design

1. **Weak TLS configuration (transport confidentiality).** The 8443 vhost
   permits protocol versions and cipher suites that are deprecated by every
   modern baseline (PCI-DSS, NIST SP 800-52r2, AWS Security Hub control
   `ACM.1`-style checks). TLSv1.0 and TLSv1.1 have known CBC/RC4 attacks
   (BEAST, POODLE-TLS, Lucky13); RC4 is cryptographically broken (RFC 7465).
2. **Unauthenticated admin interface (confidentiality + integrity).**
   `/admin` has no session, token, IP allow-list or mTLS requirement. The
   response includes synthetic PII plus a service credential. `/admin/purge-cache`
   mutates availability with any unauthenticated POST.
3. **Exposed SSH with password auth (credential attack surface).** Port 22 is
   published to the host and password authentication is enabled, so the lab
   can demonstrate brute-force detection.
4. **Self-signed certificate (identity).** Clients that disable verification
   cannot detect interception; this mirrors the corresponding AWS
   misconfiguration of serving TLS from an instance instead of an ACM-backed
   load balancer.

## Run it

```bash
make lab-up
curl -k https://localhost:8443          # weak TLS endpoint
curl http://localhost:8080/admin        # unauthenticated admin data
curl -k https://localhost:9443          # strong TLS reference
```

Capture traffic is written to `../evidence/pcaps/` from inside the container,
so no host capture privileges are required.

## Teardown

```bash
make lab-down
```

The certificate is generated at container start into
`/etc/nginx/certs/` and is not committed. All credentials and data in this
directory are fake and exist only for detection engineering practice.
