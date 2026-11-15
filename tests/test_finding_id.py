
from pipeline.normalizer import finding_id, normalize_alert


def _alert(timestamp="2026-11-15T08:15:00.000000+0000", src="192.168.65.1", dst="192.168.16.2"):
    return {
        "timestamp": timestamp,
        "event_type": "alert",
        "src_ip": src,
        "src_port": 50000,
        "dest_ip": dst,
        "dest_port": 8080,
        "proto": "TCP",
        "alert": {
            "signature_id": 1000004,
            "signature": "VPCSentry unauthenticated access to /admin",
            "category": "Attempted Administrator Privilege Gain",
            "severity": 1,
        },
    }


def test_same_alert_in_same_bucket_has_same_finding_id():
    first = finding_id("sig", "1.1.1.1", "2.2.2.2", "2026-11-15T08:15:00+0000")
    second = finding_id("sig", "1.1.1.1", "2.2.2.2", "2026-11-15T08:19:59+0000")
    assert first == second


def test_different_bucket_or_endpoint_changes_finding_id():
    base = finding_id("sig", "1.1.1.1", "2.2.2.2", "2026-11-15T08:15:00+0000")
    later = finding_id("sig", "1.1.1.1", "2.2.2.2", "2026-11-15T08:20:01+0000")
    other_src = finding_id("sig", "9.9.9.9", "2.2.2.2", "2026-11-15T08:15:00+0000")
    other_dst = finding_id("sig", "1.1.1.1", "3.3.3.3", "2026-11-15T08:15:00+0000")
    other_sig = finding_id("other", "1.1.1.1", "2.2.2.2", "2026-11-15T08:15:00+0000")
    assert len({base, later, other_src, other_dst, other_sig}) == 5


def test_suricata_timestamp_with_offset_is_parsed():
    digest_a = finding_id("sig", "1.1.1.1", "2.2.2.2", "2026-11-15T08:15:00.123456+0000")
    digest_b = finding_id("sig", "1.1.1.1", "2.2.2.2", "2026-11-15T08:15:00+0000")
    assert digest_a == digest_b


def test_normalize_alert_produces_dedup_fields():
    finding = normalize_alert(_alert())
    expected_id = finding_id(
        "VPCSentry unauthenticated access to /admin", "192.168.65.1", "192.168.16.2",
        "2026-11-15T08:15:00.000000+0000",
    )
    assert finding["finding_id"] == expected_id
    assert finding["signature_id"] == 1000004
    assert finding["severity"] == "1"
    assert finding["src_ip"] == "192.168.65.1"
    assert finding["dest_port"] == 8080
    assert finding["status"] == "open"
    assert finding["pcap_pointer"].endswith("attack.pcap")
    assert finding["ts_bucket"].startswith("2026-11-15T08:15:00")
