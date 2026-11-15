from pathlib import Path

from tools.scan import parse_nmap

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_nmap_extracts_open_ports_services_and_scripts():
    summary = parse_nmap(FIXTURES / "sample_nmap.xml")

    assert len(summary["hosts"]) == 1
    host = summary["hosts"][0]
    assert host["status"] == "up"
    assert host["addresses"][0]["addr"] == "192.168.16.2"
    assert host["hostnames"] == ["vpcsentry-lab"]
    assert host["open_port_count"] == 3

    ports = host["open_ports"]
    assert [p["port"] for p in ports] == [22, 8080, 8443]

    ssh = ports[0]
    assert ssh["service"] == "ssh"
    assert ssh["product"] == "OpenSSH"
    assert ssh["version"] == "8.6"

    http = ports[1]
    assert http["service"] == "http"
    assert http["scripts"][0]["id"] == "http-title"
    assert "VPCSentry" in http["scripts"][0]["output"]

    assert ports[2]["tunnel"] == "ssl"


def test_parse_nmap_excludes_closed_ports():
    summary = parse_nmap(FIXTURES / "sample_nmap.xml")
    ports = {p["port"] for p in summary["hosts"][0]["open_ports"]}
    assert 9999 not in ports
    assert summary["hosts"][0]["open_port_count"] == len(ports)
