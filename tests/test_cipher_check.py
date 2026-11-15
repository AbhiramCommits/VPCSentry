from pathlib import Path

from tools.cipher_check import parse_nmap_ciphers

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_nmap_ciphers_groups_by_protocol():
    text = (FIXTURES / "ssl_enum.txt").read_text(encoding="utf-8")
    parsed = parse_nmap_ciphers(text)

    assert set(parsed) == {"TLSv1.0", "TLSv1.1", "TLSv1.2"}
    tls10 = [c["name"] for c in parsed["TLSv1.0"]["ciphers"]]
    assert "TLS_RSA_WITH_RC4_128_SHA" in tls10
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in tls10

    tls12 = [c["name"] for c in parsed["TLSv1.2"]["ciphers"]]
    assert "TLS_RSA_WITH_AES_128_CBC_SHA" in tls12

    assert parsed["TLSv1.0"]["cipher_preference"] == "server"
    assert any("Forward Secrecy" in warning for warning in parsed["TLSv1.0"]["warnings"])


def test_parse_nmap_ciphers_ignores_noise():
    parsed = parse_nmap_ciphers("Starting Nmap\nNmap done\n")
    assert parsed == {}
