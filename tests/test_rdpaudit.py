import argparse
import base64

from rdpaudit import _ntlm as ntlm
from rdpaudit import cli

CERT = base64.b64decode(
    "MIIBijCCAS+gAwIBAgIUISGux7IvKCzJDkUOcxEbVVMKjR4wCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPd3MwMS5jb3JwLmxvY2FsMB4XDTI2MTIwODIwMzUzMVoXDTI3"
    "MDEwNzIwMzUzMVowGjEYMBYGA1UEAwwPd3MwMS5jb3JwLmxvY2FsMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9fXltsypHkZN4vRChV0k+TiNEWpXNpj8ema+Bd+0"
    "lh8XQDqVWGGvJ+m+LsbfaqnzK+gYT8pdqNBrpUgnj50AvqNTMFEwHQYDVR0OBBYEFKTqah04MZtGFXxYyvzqrHp+ujHGMB8GA1UdIwQYMBaAFKTqah04MZtGFXxYyvzq"
    "rHp+ujHGMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAMpl8TGrMmSvn48AMabtTbGyqWEvPJXDdly8xSbUsNR3AiEAueBPLJ9zMJm65CWxmSsgCCqS"
    "b8HpUd3neP63E5En4aE=")


def test_parse_cert():
    c = cli.parse_cert(CERT)
    assert c["subject"] == "CN=ws01.corp.local" and c["self_signed"]
    assert c["not_after"].startswith("2027-01-07T20:35:31")
    assert cli.parse_cert(b"") == {}


def args(**kw):
    a = argparse.Namespace(port=3389, timeout=1, no_smb=False, report_self_signed=False)
    a.__dict__.update(kw)
    return a


def setup(monkeypatch, answers, version=None, tls=None):
    """answers: {protocols bitmask: neg dict}."""
    monkeypatch.setattr(cli, "negotiate", lambda h, p, proto, t, keep=False: (answers.get(proto), None))
    monkeypatch.setattr(cli, "tls_info", lambda h, p, proto, t, maximum=None:
                        (tls if maximum is None else ({"version": "TLSv1", "cert": {}} if tls and tls.get("old") else None)))
    ch = ntlm.Challenge(0, b"\x00" * 8, info={ntlm.AV_NB_COMPUTER: "WS01", ntlm.AV_NB_DOMAIN: "CORP"}, version=version) if version else None
    monkeypatch.setattr(cli.ntlminfo, "via_rdp", lambda h, p, t: (ch, 2))
    monkeypatch.setattr(cli.ntlminfo, "via_smb", lambda h, p, t: ch)


SEL = lambda v: {"selected": v, "failure": None}  # noqa: E731
FAIL = lambda v: {"selected": None, "failure": v}  # noqa: E731


def test_nla_required_modern(monkeypatch):
    setup(monkeypatch, {0x0B: SEL(2), 0: FAIL(5), 1: FAIL(5)}, version=(10, 0, 26100),
          tls={"version": "TLSv1.3", "cert": cli.parse_cert(CERT)})
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["nla"] == "required" and findings == []
    assert rows[0]["host_name"] == "WS01" and "(self-signed)" in rows[0]["cert"]


def test_win7_without_nla(monkeypatch):
    setup(monkeypatch, {0x0B: SEL(2), 0: SEL(0), 1: SEL(1)}, version=(6, 1, 7601), tls={"version": "TLSv1.2", "cert": {}, "old": True})
    rows, findings = cli.audit("10.0.0.5", args())
    by = {f.check: f for f in findings}
    assert by["rdp-nla-not-required"].severity == "medium"
    assert by["rdp-standard-security"].severity == "medium"
    assert by["rdp-bluekeep-candidate"].severity == "high"
    assert "rdp-old-tls" in by and rows[0]["nla"] == "offered"


def test_tls_only_legacy_server(monkeypatch):
    setup(monkeypatch, {0x0B: SEL(1), 0: FAIL(1), 1: SEL(1)}, tls={"version": "TLSv1.2", "cert": cli.parse_cert(CERT)})
    rows, findings = cli.audit("10.0.0.5", args(report_self_signed=True))
    checks = [f.check for f in findings]
    assert checks == ["rdp-nla-not-required", "rdp-self-signed"] and rows[0]["nla"] == "not supported"


def test_not_rdp(monkeypatch):
    setup(monkeypatch, {})
    assert cli.audit("10.0.0.5", args()) is None
