# VPCSentry

An AWS-native network detection and vulnerability assessment lab: a
deliberately weak target, real Nmap/OpenSSL assessment, PCAP capture and
dissection, hand-authored Suricata rules with measured true/false positives,
and a serverless findings pipeline on LocalStack. The Terraform under `infra/`
describes the equivalent real AWS deployment.

**Lab only.** Every exploit in this repository targets the self-hosted,
synthetic target started by `make lab-up`. See `SECURITY.md`.

Full architecture, run instructions and measured results are filled in after
the assessment, detection and pipeline phases run.
