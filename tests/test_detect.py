from pathlib import Path

from tools.detect import build_rule_metrics, parse_alerts, parse_rules

FIXTURES = Path(__file__).parent / "fixtures"
RULES = Path(__file__).parents[1] / "detection" / "local.rules"


def test_parse_rules_reads_sids_and_messages():
    rules = parse_rules(RULES)
    by_sid = {rule["sid"]: rule for rule in rules}
    assert set(by_sid) == {1000001, 1000002, 1000003, 1000004}
    assert "port scan" in by_sid[1000001]["msg"]
    assert by_sid[1000004]["proto"] == "http"


def test_tp_fp_computation_uses_attack_and_benign_counts():
    rules = parse_rules(RULES)
    attack = parse_alerts(FIXTURES / "sample_eve.json")
    benign = parse_alerts(FIXTURES / "sample_benign_eve.json")

    # The fixture's flow event must not count as an alert.
    assert len(attack) == 4

    metrics = {m["sid"]: m for m in build_rule_metrics(rules, attack, benign)}

    assert metrics[1000001]["true_positives"] == 2
    assert metrics[1000001]["false_positives"] == 1
    assert metrics[1000001]["precision"] == 0.6667
    assert metrics[1000001]["verdict"] == "TP with FP"

    assert metrics[1000002]["true_positives"] == 1
    assert metrics[1000002]["false_positives"] == 0
    assert metrics[1000002]["verdict"] == "TP"

    assert metrics[1000003]["true_positives"] == 0
    assert metrics[1000003]["verdict"] == "no detection"

    assert metrics[1000004]["true_positives"] == 1
    assert metrics[1000004]["false_positives"] == 0
