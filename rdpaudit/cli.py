"""RDPAudit — Remote Desktop security configuration: Network Level Authentication, Standard RDP Security (RC4, no
server authentication), TLS versions and certificate, OS build from CredSSP / SMB, and BlueKeep-era hosts without
NLA. Negotiation only: no logon is attempted."""
from __future__ import annotations

import functools
import socket
import ssl
import struct

from . import __version__
from . import _core as core
from . import _ntlminfo as ntlminfo
from . import _services as svc
from . import _winver as winver
from ._x509 import parse_cert  # noqa: F401

PROTO_RDP, PROTO_SSL, PROTO_HYBRID, PROTO_RDSTLS, PROTO_HYBRID_EX = 0, 1, 2, 4, 8
PROTO_NAMES = {0: "Standard RDP Security", 1: "TLS", 2: "CredSSP (NLA)", 4: "RDSTLS", 8: "CredSSP early user auth (NLA)"}
FAILURES = {1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER", 4: "INCONSISTENT_FLAGS",
            5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"}
BLUEKEEP_BUILDS = {2600, 3790, 6000, 6001, 6002, 6003, 7600, 7601}


def negotiate(host: str, port: int, protocols: int, timeout: float, keep: bool = False):
    """Returns (neg dict | None, socket if keep and a protocol was selected)."""
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(svc.rdp_request(protocols))
        data = s.recv(1024)
        neg = svc.parse_rdp_neg(data)
        if keep and neg and neg.get("selected") is not None:
            return neg, s
        return neg, None
    finally:
        if not keep:
            s.close()


ENC_LEVELS = {0: "None", 1: "Low", 2: "Client Compatible", 3: "High", 4: "FIPS"}
ENC_METHODS = {0: "none", 1: "40-bit", 2: "128-bit", 8: "56-bit", 0x10: "FIPS"}


def _ber_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def _per_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])


def mcs_connect_initial() -> bytes:
    """MCS Connect-Initial with a GCC Conference Create Request carrying CS_CORE, CS_SECURITY (all methods) and an
    empty CS_NET (MS-RDPBCGR 2.2.1.3). The server answers with its SC_SECURITY settings."""
    core_blk = (struct.pack("<IHHHHII", 0x00080004, 1024, 768, 0xCA01, 0xAA03, 0x409, 2600) + "PROBE".encode("utf-16-le").ljust(32, b"\0")
                + struct.pack("<III", 4, 0, 12) + b"\0" * 64
                + struct.pack("<HHIHHH", 0xCA01, 1, 0, 0x18, 0x07, 1) + b"\0" * 64 + struct.pack("<BBI", 0, 0, 0))
    blocks = (struct.pack("<HH", 0xC001, 4 + len(core_blk)) + core_blk
              + struct.pack("<HHII", 0xC002, 12, 0x1B, 0) + struct.pack("<HHI", 0xC003, 8, 0))
    ccr = b"\x00\x08\x00\x10\x00\x01\xc0\x00Duca" + _per_len(len(blocks)) + blocks
    gcc = b"\x00\x05\x00\x14\x7c\x00\x01" + _per_len(len(ccr)) + ccr
    target = bytes.fromhex("3019020122020102020100020101020100020101" "0202ffff" "020102")
    minimum = bytes.fromhex("3019020101020101020101020101020100020101" "02020420" "020102")
    maximum = bytes.fromhex("301c0202ffff0202fc170202ffff0201010201000201010202ffff020102")
    body = b"\x04\x01\x01\x04\x01\x01\x01\x01\xff" + target + minimum + maximum + b"\x04" + _ber_len(len(gcc)) + gcc
    mcs = b"\x7f\x65" + _ber_len(len(body)) + body
    x224 = b"\x02\xf0\x80" + mcs
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def parse_sc_security(data: bytes) -> dict | None:
    """Finds the SC_SECURITY block (type 0x0C02) in an MCS Connect-Response."""
    i = 0
    while True:
        i = data.find(b"\x02\x0c", i)
        if i < 0 or i + 12 > len(data):
            return None
        ln, method, level = struct.unpack_from("<HII", data, i + 2)
        if ln >= 12 and level in ENC_LEVELS and method in ENC_METHODS:
            return {"method": method, "level": level}
        i += 2


def standard_security(host: str, port: int, timeout: float) -> dict | None:
    """Encryption method / level of Standard RDP Security (only meaningful when the server accepts it)."""
    neg, s = negotiate(host, port, PROTO_RDP, timeout, keep=True)
    if not s:
        return None
    try:
        s.sendall(mcs_connect_initial())
        data = b""
        while len(data) < 4 or len(data) < struct.unpack(">H", data[2:4])[0]:
            ch = s.recv(4096)
            if not ch:
                break
            data += ch
        return parse_sc_security(data)
    except (OSError, struct.error):
        return None
    finally:
        s.close()


def _ctx(maximum=None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if maximum is not None:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.maximum_version = maximum
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    return ctx


def tls_info(host: str, port: int, proto: int, timeout: float, maximum=None) -> dict | None:
    try:
        neg, s = negotiate(host, port, proto, timeout, keep=True)
    except OSError:
        return None
    if not s:
        return None
    try:
        t = _ctx(maximum).wrap_socket(s, server_hostname=host)
        der = t.getpeercert(binary_form=True) or b""
        out = {"version": t.version() or "", "cert": parse_cert(der)}
        t.close()
        return out
    except (ssl.SSLError, OSError, ValueError):
        s.close()
        return None


# --- audit -----------------------------------------------------------------------------------------------------------

def audit(host: str, args):
    port, t = args.port, args.timeout
    try:
        best, _ = negotiate(host, port, PROTO_SSL | PROTO_HYBRID | PROTO_HYBRID_EX, t)
    except OSError as e:
        core.debug("%s: %s" % (host, e))
        return None
    if best is None:
        core.debug("%s:%d: not RDP" % (host, port))
        return None
    std, _ = negotiate(host, port, PROTO_RDP, t)
    tls_only, _ = negotiate(host, port, PROTO_SSL, t)
    std_ok = bool(std and std.get("selected") == PROTO_RDP)
    tls_no_nla = bool(tls_only and tls_only.get("selected") == PROTO_SSL)
    nla = best.get("selected") in (PROTO_HYBRID, PROTO_HYBRID_EX)
    nla_required = nla and not std_ok and not tls_no_nla
    row = {"host": host, "port": port, "nla": "required" if nla_required else ("offered" if nla else "not supported"),
           "standard_rdp": "accepted" if std_ok else "refused (%s)" % FAILURES.get((std or {}).get("failure"), "?"),
           "tls_without_nla": "accepted" if tls_no_nla else "refused", "tls": "", "old_tls": "", "cert": "", "os": "", "build": "",
           "host_name": "", "domain": "", "encryption": ""}
    sec = standard_security(host, port, t) if std_ok and not args.no_mcs else None
    if sec:
        row["encryption"] = "%s (%s)" % (ENC_LEVELS[sec["level"]], ENC_METHODS[sec["method"]])
    tls_proto = PROTO_SSL if tls_no_nla else (best.get("selected") or PROTO_SSL)
    info = tls_info(host, port, tls_proto, t) if (nla or tls_no_nla) else None
    if info:
        row["tls"] = info["version"]
        c = info["cert"]
        row["cert"] = "%s%s%s" % (c.get("subject", ""), " (self-signed)" if c.get("self_signed") else " (issuer %s)" % c.get("issuer", ""),
                                  " EXPIRED" if c.get("expired") else "")
        old = []
        for label, mx in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            o = tls_info(host, port, tls_proto, t, mx)
            if o and o["version"] in ("TLSv1", "TLSv1.1"):
                old.append(label)
        row["old_tls"] = ", ".join(old)
    ch = None
    if nla:
        ch, _ = ntlminfo.via_rdp(host, port, t)
    if (not ch or not ch.version) and not args.no_smb:
        ch = ntlminfo.via_smb(host, 445, t) or ch
    verdict = None
    if ch:
        row["host_name"], row["domain"] = ch.nb_computer, ch.nb_domain
        if ch.version:
            verdict = winver.evaluate(*ch.version)
            row["os"], row["build"] = verdict.os, ch.version[2]
    findings = []

    def find(check, title, sev, detail, evidence, remediation):
        findings.append(core.Finding(host, port, check, title, sev, detail, evidence, remediation))

    if not nla_required:
        find("rdp-nla-not-required", "RDP does not require Network Level Authentication", "medium",
             "The server accepts %s without NLA: the logon screen (and the RDP stack) is exposed to unauthenticated users, "
             "which enables pre-authentication exploits, logon-screen user enumeration and denial of service." % (
                 "Standard RDP Security" if std_ok else "TLS sessions"),
             {"standard_rdp": std_ok, "tls_without_nla": tls_no_nla, "nla_offered": nla},
             "Require NLA ('Require user authentication for remote connections by using Network Level Authentication').")
    if std_ok:
        find("rdp-standard-security", "Standard RDP Security accepted", "medium",
             "Standard RDP Security uses RC4 and no server authentication: a man in the middle can impersonate the server and "
             "read the session, including typed credentials.", {"selected": 0},
             "Set the security layer to SSL/TLS (SecurityLayer = 2) and require NLA.")
    if sec and (sec["level"] in (0, 1, 2) or sec["method"] in (0, 1, 8)):
        lvl, meth = ENC_LEVELS[sec["level"]], ENC_METHODS[sec["method"]]
        find("rdp-weak-encryption", "Standard RDP Security with encryption level %s (%s)" % (lvl, meth),
             "high" if sec["level"] == 0 or sec["method"] == 0 else "medium",
             "The server's MCS Connect-Response selects encryption level %s with %s keys. %s" % (lvl, meth, {
                 0: "Sessions are not encrypted at all: keystrokes, screen and credentials cross the network in clear text.",
                 1: "Level Low encrypts only client-to-server traffic: everything the server sends — the screen — is readable.",
                 2: "Client Compatible accepts the weakest key length the client offers, down to 40 / 56-bit RC4."}.get(
                     sec["level"], "40 / 56-bit RC4 keys can be broken offline from a capture.")),
             {"level": lvl, "method": meth}, "Set 'Set client connection encryption level' to High, and better: the security "
             "layer to SSL/TLS with NLA, which retires Standard RDP Security altogether.")
    cert = info["cert"] if info else {}
    if cert.get("key") == "RSA" and 0 < cert.get("bits", 0) < 2048:
        find("rdp-cert-weak-key", "RDP certificate uses a %d-bit RSA key" % cert["bits"], "low",
             "The RDP TLS certificate has a %d-bit RSA key; 2048 bits is the minimum (NIST, CA/B Forum)." % cert["bits"],
             {"cert": cert}, "Issue a certificate with a 2048-bit or larger key (Remote Desktop Authentication template).")
    if cert.get("signature", "").lower().startswith(("sha1", "md5", "md2", "ecdsa-with-sha1", "dsa-with-sha1")):
        find("rdp-cert-weak-signature", "RDP certificate signed with %s" % cert["signature"], "low",
             "The RDP certificate's signature uses %s, which is broken for collision resistance." % cert["signature"],
             {"cert": cert}, "Reissue the certificate with SHA-256 or better.")
    if row["old_tls"]:
        find("rdp-old-tls", "RDP accepts %s" % row["old_tls"], "low",
             "Deprecated TLS versions are accepted on the RDP listener.", {"versions": row["old_tls"]},
             "Disable TLS 1.0 / 1.1 in SCHANNEL.")
    if info and info["cert"].get("expired"):
        find("rdp-cert-expired", "RDP certificate expired", "low", "The RDP certificate expired on %s." % info["cert"]["not_after"],
             {"cert": info["cert"]}, "Renew the certificate (or let the self-signed one regenerate).")
    if info and info["cert"].get("self_signed") and args.report_self_signed:
        find("rdp-self-signed", "RDP uses a self-signed certificate", "info",
             "Clients cannot verify the server and users learn to click through certificate warnings.", {"cert": info["cert"]},
             "Issue RDP certificates from the enterprise CA (Remote Desktop Authentication template) via GPO.")
    if verdict and verdict.build in BLUEKEEP_BUILDS:
        find("rdp-bluekeep-candidate", "BlueKeep-era Windows with RDP exposed (%s)" % verdict.os, "high" if not nla_required else "medium",
             "%s answers on RDP%s. CVE-2019-0708 (BlueKeep) affects this build if the May 2019 update is missing; the tool does not "
             "test the vulnerability itself.%s" % (verdict.os, " without NLA" if not nla_required else " (NLA required, which "
                                                   "limits BlueKeep to authenticated attackers)", " The OS is end-of-life." if verdict.status == "end-of-life" else ""),
             {"build": verdict.build, "os": verdict.os, "nla_required": nla_required},
             "Upgrade the OS; until then require NLA and restrict 3389 to admin networks.")
    elif verdict and verdict.status == "end-of-life":
        find("rdp-eol-os", "End-of-life Windows with RDP exposed (%s)" % verdict.os, "medium",
             "%s no longer receives security updates and answers on RDP." % verdict.os, {"build": verdict.build},
             "Upgrade or isolate the host.")
    return [row], findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("rdp", "ms-wbt-server"), ports=(args.port,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("rdpaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("nla", "NLA"), ("standard_rdp", "STANDARD RDP"), ("tls_without_nla", "TLS W/O NLA"), ("tls", "TLS"),
           ("old_tls", "OLD TLS"), ("encryption", "STD ENCRYPTION"), ("os", "OS"), ("host_name", "NAME"), ("cert", "CERTIFICATE")]


def parser():
    p = core.base_parser("rdpaudit", "Remote Desktop security: NLA, Standard RDP Security, TLS versions and certificate, OS build, "
                         "BlueKeep-era hosts. Negotiation only.", __version__,
                         epilog="examples:\n  rdpaudit 10.0.0.0/24\n  rdpaudit --from scan.json -o rdp.json")
    g = p.add_argument_group("options")
    g.add_argument("--port", type=int, default=3389, help="RDP port (default %(default)s)")
    g.add_argument("--no-smb", action="store_true", help="do not use SMB (445) to read the OS build when NLA is off")
    g.add_argument("--report-self-signed", action="store_true", help="add an info finding for self-signed certificates")
    g.add_argument("--no-mcs", action="store_true", help="do not read the Standard RDP Security encryption level (MCS Connect-Initial)")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
