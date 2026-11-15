# Security policy — VPCSentry

## Scope: lab only

VPCSentry is a deliberately vulnerable, self-hosted training lab. Every
offensive action in this repository targets **only** the workload started by:

```bash
make lab-up
```

That workload runs inside Docker on the local machine, publishes ports only to
the host, uses synthetic customer data, and contains no real credentials. The
PoC (`tools/exploit_admin.py`), Nmap scans and TLS handshake tests must never be
pointed at a third-party system or a public IP address.

The Terraform under `infra/` describes a real AWS deployment that is
intentionally insecure (open security group, weak TLS, unauthenticated admin
API). It is provided as an assessment-definition artifact and must not be
applied to a production account. The `use_localstack` provider override exists
so the pipeline services can be exercised without billing or exposing any
workload.

## Data and credentials

- All customer records, API keys, tokens and SSH credentials in `target/` are
  fake and generated for the lab.
- Captured pcaps contain only local lab traffic and synthetic HTTP payloads.
- No AWS account credentials are stored in the repository. LocalStack uses the
  literal dummy credentials `test` / `test`.
- The self-signed certificate is generated at container start and is not
  committed.

## Safe operation

1. Keep the target ports bound to localhost.
2. Run `make lab-down` when finished.
3. Do not commit real pcaps, cloud credentials, or production Terraform state.
4. The Terraform backend is local by default; treat any state file as
   sensitive.

## Reporting a problem

This is a training repository, not a hosted service. If you find a defect in
the lab tooling itself (for example, a capture or cleanup path that could touch
host resources outside the lab), open an issue with reproduction steps and the
affected command. Please do not include live credentials or third-party data in
a report.
