# VPCSentry

VPCSentry is an AWS-native network detection and vulnerability assessment lab.
It stands up a deliberately weak workload, assesses it with real offensive
tooling, captures and dissects the traffic, writes hand-authored Suricata
rules that catch the attack, and carries the resulting alerts through a
serverless findings pipeline — all locally and at zero AWS cost.

The repository contains two parallel truths:

- `target/` is the live lab: a Dockerized nginx + OpenSSH + admin API workload
  that intentionally has weak TLS, an unauthenticated admin endpoint, and an
  exposed SSH service.
- `infra/` is the real AWS definition of the same architecture: VPC, public
  subnet, intentionally open security group, EC2 weak workload, encrypted S3
  evidence bucket, DynamoDB findings table, SQS queue, normalizer Lambda and
  least-privilege IAM. It passes `terraform init -backend=false` and
  `terraform validate`; the AWS services are also exercised live on LocalStack.

**Everything is lab-only.** Exploitation targets the self-hosted target
started by `make lab-up`, never a third party. See [SECURITY.md](SECURITY.md).

## The offensive + defensive story

1. **Offence.** Nmap discovers four exposed services. `openssl s_client` and
   Nmap's `ssl-enum-ciphers` prove that TLS 1.0/1.1 and RC4/3DES/CBC-SHA1 are
   negotiable. A pure-Python PoC reads 25 synthetic customer records from
   `/admin` without credentials, then performs an unauthenticated state change.
2. **Evidence.** `tcpdump` captures the entire scan + exploit session from
   inside the target container (no host capture privileges needed), plus a
   benign browsing baseline from the same workload.
3. **Defence.** Tshark dissects the handshake and HTTP request. Four
   hand-authored Suricata rules detect the scan, legacy TLS 1.0 and 1.1, and
   unauthenticated `/admin` access. The rules are measured against both pcaps.
4. **Operations.** Alerts flow through SQS to a Lambda that deduplicates them
   by `sha256(signature + src + dst + time-bucket)`, writes encrypted evidence
   to S3, and upserts findings into DynamoDB. An exported dashboard and an
   incident timeline describe how an analyst triages the result.

## Architecture

```text
                    ┌──────────────────────────────────────────────┐
                    │              weak target (Docker)            │
  Nmap / OpenSSL /  │  nginx :8443  TLSv1.0/1.1, RC4, 3DES        │
  admin PoC ───────▶│  admin API :8080  /admin with NO auth        │
                    │  sshd :22  password auth                     │
                    │  nginx :9443  strong-TLS reference           │
                    └───────────────┬──────────────────────────────┘
                                    │ tcpdump -i eth0 (in container)
                                    ▼
                    evidence/pcaps/attack.pcap + benign.pcap
                                    │
                                    ▼
              Suricata 8 offline replay (-S detection/local.rules)
                                    │ eve.json
                                    ▼
                 detection/eve.json ──▶ SQS: vpcsentry-alerts
                                    │
                                    ▼
                 Lambda: pipeline/normalizer.py (dedup + normalize)
                          │                         │
                          ▼                         ▼
              S3: evidence/alerts/*.json    DynamoDB: findings
              (SSE-KMS in AWS)              (finding_id PK, severity GSI)
                                                        │
                                                        ▼
                                      detection/dashboard.ndjson (Kibana)
                                      reports/incident_timeline.md
```

The real-AWS counterpart is the same pipeline with managed services:

| Layer | Real AWS (`infra/`) | Local lab |
|---|---|---|
| Weak workload | `aws_instance` t3.micro in a public subnet, user_data installs weak nginx | Docker target on 8080/8443/9443/2222 |
| Exposure | Security group 0.0.0.0/0 on 22/8080/8443 (commented misconfigs) | Published host ports |
| Evidence | S3 + SSE-KMS + public-access-block + TLS-only bucket policy | LocalStack S3 + SSE |
| Findings | DynamoDB `finding_id` PK, `severity-index` GSI | LocalStack DynamoDB |
| Queue | SQS + DLQ | LocalStack SQS |
| Compute | Lambda python3.11, SQS event source mapping | LocalStack Lambda |
| Identity | Least-privilege Lambda role/policy | LocalStack IAM role/policy |
| Detection | Suricata offline replay | Suricata offline replay |
| Dashboard | OpenSearch/Kibana | `detection/dashboard.ndjson` export |

## Quick start

Prerequisites: Docker + Compose, Python 3.11+, Nmap, Suricata, tshark,
Terraform 1.5+. On macOS:

```bash
brew install nmap suricata
# tshark ships inside the Wireshark app bundle; tools resolve it automatically
brew install --cask wireshark-app
make venv            # creates .venv and installs boto3/scapy/pytest/pyyaml/rich
```

Ports 8080, 8443, 9443 and 2222 must be free on the host. If another local
service owns 8080, stop it before `make lab-up`.

```bash
make lab-up     # build + start the intentionally weak target, wait for health
make scan       # Nmap -sV -sC -p-, TLS cipher enumeration, admin PoC
make capture    # attack.pcap (scan+TLS+exploit) and benign.pcap (normal browsing)
make detect     # tshark dissection + Suricata over both pcaps + TP/FP metrics
make pipeline   # boot LocalStack, deploy SQS->Lambda->S3/DynamoDB, ingest, report
make test       # pytest (LocalStack integration test skips if it is not running)
make all        # lab-up -> scan -> capture -> detect -> pipeline -> test
```

Useful direct checks:

```bash
curl -k https://localhost:8443            # weak TLS page
curl http://localhost:8080/admin          # unauthenticated admin data
curl -k https://localhost:9443            # strong TLS reference
docker compose -f target/docker-compose.yml config
terraform -chdir=infra init -backend=false && terraform -chdir=infra validate
terraform -chdir=infra plan -var use_localstack=true   # LocalStack endpoints override
```

`make detect` and `make pipeline` replay the committed pcaps, so they work
without rebuilding the target. `make pipeline` requires Docker (LocalStack
runs Lambda functions in sibling containers via the mounted Docker socket).

## Results (actual run, 2026-11-15)

Every number below comes from the committed artifacts:
`evidence/nmap/scan.json`, `evidence/tls_weakness.json`,
`evidence/exploit_admin.json`, `detection/metrics.json`, and
`detection/pipeline_metrics.json`.

### Nmap assessment

`nmap -sV -sC -p-` found **4 open TCP ports** on the lab workload:

| Port | Service | Version |
|---:|---|---|
| 22 | SSH | OpenSSH 8.6 (protocol 2.0) |
| 8080 | HTTP | Python http.server 3.5–3.10 |
| 8443 | HTTPS | nginx 1.24.0 (weak TLS) |
| 9443 | HTTPS | nginx 1.24.0 (strong-TLS reference) |

### Weak TLS actually negotiated

`openssl s_client` completed **12/12** legacy handshake attempts; Nmap
confirmed the same four suites on every protocol version.

| Protocol | Negotiated cipher suites |
|---|---|
| TLSv1.0 | `RC4-SHA`, `DES-CBC3-SHA`, `AES128-SHA`, `AES256-SHA` |
| TLSv1.1 | `RC4-SHA`, `DES-CBC3-SHA`, `AES128-SHA`, `AES256-SHA` |
| TLSv1.2 | `RC4-SHA`, `DES-CBC3-SHA`, `AES128-SHA`, `AES256-SHA` |

The certificate is self-signed (`CN=vpcsentry-lab.local`) and no accepted
cipher provides forward secrecy. Tshark observed 133 ServerHello messages in
the attack capture, including TLS 1.0/1.1 ServerHellos selecting RC4 and 3DES.

### Exploit impact and CIA ratings

The PoC made an unauthenticated `GET /admin` that returned **25 synthetic
customer records**, the API key `AKIA-VPCSENTRY-LAB-ONLY`, and the live admin
token. An unauthenticated `POST /admin/purge-cache` then moved the service from
`operational` to `degraded` and rotated the token. The lab-only restore endpoint
returned the service to `operational` afterward.

| Finding | Pre-remediation C/I/A | Post-remediation C/I/A |
|---|---|---|
| Open security group (22/8080/8443 to 0.0.0.0/0) | High / High / High | None / None / None |
| Weak TLS (TLSv1.0/1.1, RC4, 3DES, CBC-SHA1) | High / High / Low | None / None / None |
| Unauthenticated `/admin` (read + state change) | High / High / Medium | None / None / None |

Full CVSS-style justification and remediation are in
[`reports/risk_assessment.md`](reports/risk_assessment.md).

### Suricata detection with measured TP/FP

Attack capture: **33,876 packets / 2,940,795 bytes**. Benign baseline:
**586 packets / 104,986 bytes**. Results from
`detection/metrics.json`:

| SID | Rule | TP (attack.pcap) | FP (benign.pcap) |
|---:|---|---:|---:|
| 1000001 | VPCSentry Nmap-style TCP port scan (SYN sweep) | 2 | 0 |
| 1000002 | VPCSentry legacy TLS 1.0 negotiation | 34 | 0 |
| 1000003 | VPCSentry legacy TLS 1.1 negotiation | 34 | 0 |
| 1000004 | VPCSentry unauthenticated access to /admin | 4 | 0 |
| | **Total** | **74** | **0** |

The benign baseline contains ordinary `/` and `/login` browsing plus strong
TLS 1.3 to :9443, so the scan threshold, legacy-TLS rules and `/admin` rule all
stay quiet. Details and sample alerts are in
[`reports/detection_results.md`](reports/detection_results.md).

### Serverless pipeline

`tools/ingest.py` published **74 alerts** to SQS. The normalizer collapsed them
into **6 deduplicated findings** in DynamoDB and wrote **6 encrypted evidence
objects** to S3 (**68 duplicate alerts collapsed**; occurrence counters sum to
74). Results from `detection/pipeline_metrics.json`:

| Signature | Findings | Occurrences each |
|---|---:|---:|
| Legacy TLS 1.0 negotiation | 2 | 17 + 17 |
| Legacy TLS 1.1 negotiation | 2 | 17 + 17 |
| Nmap-style TCP port scan | 1 | 2 |
| Unauthenticated `/admin` access | 1 | 4 |

Two findings per TLS rule occur because Suricata records the alert in both flow
directions (client→server and server→client), and the dedup key includes the
direction; the deduped count is still far below the 74 raw alerts. See
[`reports/pipeline_results.md`](reports/pipeline_results.md).

### Verification

- `terraform -chdir=infra init -backend=false` + `validate`: **Success! The
  configuration is valid.** Output saved in
  [`reports/terraform_validate.txt`](reports/terraform_validate.txt).
- `pytest`: **11 passed** locally, including an end-to-end LocalStack test that
  publishes the same synthetic alert twice and asserts one DynamoDB item with
  `occurrences == 2`.
- GitHub Actions (`.github/workflows/ci.yml`) installs Suricata/Nmap/tshark,
  validates Terraform, runs `make detect`, boots LocalStack, runs
  `make pipeline`, and executes the test suite.

## Repository map

```text
infra/                real AWS Terraform (validate/plan; LocalStack endpoint override)
target/               Dockerized weak target + per-weakness documentation
tools/                scan, cipher_check, exploit_admin, capture, dissect, detect, ingest, deploy_local, pipeline_report
detection/            local.rules, suricata.yaml, metrics.json, eve.json, dashboard.ndjson
pipeline/             normalizer Lambda handler and packaging
evidence/             nmap XML, TLS/exploit JSON, attack.pcap, benign.pcap, capture summary
reports/              risk assessment, traffic analysis, detection results, incident timeline, pipeline results
tests/                pytest suite with committed nmap/eve fixtures
.github/workflows/    CI that proves the detection + pipeline path
```

## Notes and limitations

- The lab is intentionally insecure; it binds to localhost/container network
  only and must not be deployed to a public host.
- The Terraform EC2/VPC portion is validated against the AWS provider but is
  not applied to a real account (that would bill). The S3/SQS/DynamoDB/Lambda/
  IAM portion runs live on LocalStack.
- Suricata TP counts are alert firings, not distinct events; thresholded rules
  intentionally fire more than once for one scan. Deduplication happens in the
  pipeline, which is why 74 alerts become 6 findings.
- The container-side capture requires Docker's default `NET_RAW` capability. No
  host packet-capture privileges or `sudo` are used.
- On macOS, tshark is resolved from `$TSHARK`, `PATH`,
  `/Applications/Wireshark.app/...`, or `~/Applications/Wireshark.app/...`.

## Licence

MIT — see [LICENSE](LICENSE).
