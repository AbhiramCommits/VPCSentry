# VPCSentry

A small security lab: a deliberately weak server is scanned and attacked, Suricata rules detect it in the captured traffic, and the alerts become findings.
The findings pipeline is SQS, a Lambda function, S3 and DynamoDB.
Terraform describes the same lab for AWS.

Environment: everything below ran on one laptop. The server is a Docker container and LocalStack stands in for AWS. Nothing has run in an AWS account yet. Attack only the container from this repo; see [SECURITY.md](SECURITY.md).

```
Nmap, OpenSSL, admin request -> weak server (Docker) -> traffic capture -> Suricata -> alerts
                                                                                        |
                                    DynamoDB findings + S3 evidence <- Lambda <- SQS <--+
```

## Results

What the assessment found:

| Weakness | Shown by |
|---|---|
| TLS 1.0 and 1.1 with RC4 and 3DES | 12 of 12 old handshakes accepted |
| `/admin` without a login | 25 made-up customer records read, service state changed |
| SSH and both web ports exposed | 4 open TCP ports in a full scan |

What the four rules reported on two captures:

| Rule | Attack capture (33,876 packets) | Normal capture (586 packets) |
|---|---:|---:|
| TCP port scan | 2 | 0 |
| TLS 1.0 | 34 | 0 |
| TLS 1.1 | 34 | 0 |
| `/admin` without credentials | 4 | 0 |

The rules were written for this attack and tested on it, so the table shows that they work here, not how well they would do on other traffic. The normal capture is small.

The pipeline turned the 74 alerts into 6 findings, with one encrypted evidence file each. Sending an alert twice raises its count and adds no finding.

Sources: [detection](reports/detection_results.md), [pipeline](reports/pipeline_results.md), [risk assessment](reports/risk_assessment.md), [traffic analysis](reports/traffic_analysis.md), [incident timeline](reports/incident_timeline.md).

## What has been checked

| Checked | Not checked |
|---|---|
| Detection on the saved captures, in CI | Live traffic |
| The pipeline and its duplicate handling on LocalStack, in CI | The pipeline in AWS |
| The Terraform plan, with a mocked AWS | Creating the resources, or the server's setup script on EC2 |
| | The Kibana dashboard file |

## How to run

Needs Docker, Python 3.11, Nmap, Suricata, tshark and Terraform 1.7 or newer.

```bash
make venv
make detect     # uses the saved captures
make pipeline   # starts LocalStack
make test
make all        # also builds the server, attacks it and captures the traffic
```

For AWS, `scripts/aws_up.sh` needs your own IP address: only that address can reach the vulnerable server. It also sets a $10 budget alert. `scripts/aws_down.sh` deletes everything and lists what is still tagged.

## Limitations

- One server, one attack and four rules.
- Each TLS rule gives two findings, because the two traffic directions count as different.
- The risk ratings are judgements, not the output of a scoring tool.

## What I learned

- Zero false positives on 586 packets of traffic from my own lab is weak evidence. Rules need unfamiliar traffic before the number means much.
- Alerts are not incidents. One scan and one attack gave 74 alerts, and grouping them by rule, address and time made the result readable.
- A lab that is vulnerable on purpose still needs a fence. The first Terraform version opened it to the whole internet; now it refuses anything but a single address.
