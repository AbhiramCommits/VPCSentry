# VPCSentry incident timeline

Ops-sec write-up for the events detected in the 2026-11-15 lab run. Times are
from `detection/metrics.json` (local -0800 capture time). The dashboard export
is `detection/dashboard.ndjson`; panel names below match its saved objects.
Pipeline finding ids come from `detection/pipeline_metrics.json`.

## IR-2026-1115-01 — Legacy TLS negotiation (CRITICAL)

- **Detection:** Suricata SIDs 1000002 (TLS 1.0) and 1000003 (TLS 1.1),
  **34 true positives each**, first at `2026-11-15T00:17:15-0800` from
  `192.168.65.1` to `192.168.16.2:8443`. Nmap independently reported RC4,
  3DES and CBC-SHA1 suites on all three legacy protocol versions.
- **Triage:** Dashboard panel **"Findings by severity"** moves to severity 3
  for both TLS rules; **"Findings by signature"** shows the two TLS signatures
  at 17 occurrences each after pipeline dedup. No benign-baseline alerts
  (0 FP), so this is not a scanning false alarm.
- **Containment:** Restrict ingress 8443 to the assessment network; disable
  TLSv1.0/1.1 and RC4/3DES at the listener; rotate any credential that may
  have traversed the legacy session.
- **Remediation:** Move TLS termination to ALB + ACM with a TLS 1.2+ /
  AEAD-only policy (`ssl_protocols TLSv1.2 TLSv1.3` in the lab reference
  endpoint on :9443). Add the Suricata legacy-version rules to the production
  ruleset and alert at severity 1 for repeated hits.
- **Verification:** Re-run `make scan`; `evidence/tls_weakness.json` should
  report no TLS 1.0/1.1 and no RC4/3DES. Benign baseline must stay at 0 FP.

## IR-2026-1115-02 — Nmap-style port scan (HIGH)

- **Detection:** SID 1000001, **2 true positives**, first at
  `2026-11-15T00:17:16-0800` from `192.168.16.3` (scan sidecar) to
  `192.168.16.2`. The rule is a thresholded SYN sweep (100 SYNs / 5 s).
- **Triage:** **"Findings by signature"** shows the scan signature with
  2 occurrences in DynamoDB (two threshold windows from one scan). Nmap had
  just enumerated four open services: SSH/22, admin/8080, weak TLS/8443,
  strong TLS/9443.
- **Containment:** Deny the scanner source at the security group/network ACL,
  rate-limit SYNs at the edge, and capture the source for threat intel.
- **Remediation:** Remove `0.0.0.0/0` ingress for 22/8080/8443; expose only
  the load balancer; enable VPC Flow Logs and GuardDuty EC2 finding types
  (Recon:EC2/Portscan).
- **Verification:** `make detect` again — scan rule should fire on the attack
  pcap and remain at 0 FP on the benign browsing baseline.

## IR-2026-1115-03 — Unauthenticated admin access (CRITICAL)

- **Detection:** SID 1000004, **4 true positives**, first at
  `2026-11-15T00:17:32-0800` from `192.168.65.1` to `192.168.16.2:8080`
  (`GET /admin/status`, `GET /admin`, `POST /admin/purge-cache`,
  `POST /admin/restore`). None carried an Authorization header.
- **Triage:** Pipeline finding `821bbd4fdfc8...` has **4 occurrences** and
  severity 1. Evidence object:
  `s3://vpcsentry-evidence-localstack/evidence/alerts/821bbd4fdfc8d38ac764fcb10776067f148be52910f8781084dc1b38d7e2bbd8.json`.
  The PoC shows 25 synthetic records, an API key and the live admin token
  disclosed, followed by a token rotation and `degraded` state.
- **Containment:** Block 8080 at the edge immediately, disable
  `/admin/purge-cache`, rotate the admin token and API key, and invalidate any
  sessions issued before containment. Preserve the pcap and S3 evidence.
- **Remediation:** Require authentication and role checks on `/admin*`,
  remove secrets from responses, add an authorization regression test, and
  put the admin API behind an authenticating proxy or private subnet.
- **Verification:** `make detect` should still detect the archived attack
  pcap, while a request with a valid Authorization header does not alert.

## IR-2026-1115-04 — Exposed SSH with password authentication (HIGH, supporting)

- **Detection:** Nmap reported `22/tcp OpenSSH 8.6` with password auth
  enabled. No dedicated Suricata rule fired for SSH in this iteration, so this
  is an exposure observation rather than an alert-driven incident.
- **Triage:** SSH is published as host port 2222 and in the Terraform security
  group as 22/tcp from `0.0.0.0/0`. It is part of the open-security-group
  finding in `reports/risk_assessment.md`.
- **Containment:** Remove public SSH ingress; restrict to a bastion/VPN.
- **Remediation:** Key-only authentication, SSM Session Manager, and
  GuardDuty brute-force detection. Add an SSH brute-force Suricata rule in the
  next iteration.

## Dashboard mapping

| Dashboard panel | Purpose | Data |
|---|---|---|
| Findings by severity | Triage queue ordering | DynamoDB findings (fed to OpenSearch) |
| Findings by signature | Which detections dominate | `signature` terms aggregation |
| Findings table | Analyst drill-down | `signature, severity, src_ip, dest_ip, occurrences, status` |
| Findings over time | Detection volume / campaign view | `last_seen` date histogram |

The exported dashboard is intentionally simple: it reflects the pipeline's
deduplicated findings store, not raw packet logs. Raw context stays in
`evidence/pcaps/attack.pcap` and the encrypted S3 evidence objects.
