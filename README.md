# RDPAudit

[![CI](https://github.com/BegdeBekir/RDPAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/RDPAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit Remote Desktop listeners: is Network Level Authentication required, is Standard RDP Security (RC4, no server authentication) still accepted, which TLS versions and certificate, which Windows build — and which BlueKeep-era hosts expose RDP without NLA.**

RDP is everywhere inside a network and its configuration is rarely checked host by host. RDPAudit negotiates with
each listener three times — offering only Standard RDP Security, only TLS, and TLS + CredSSP — and reports what
the server accepts: NLA required, NLA offered but not enforced, TLS without NLA, or legacy Standard RDP Security
that a man in the middle can read. It records the TLS version and certificate (subject, issuer, self-signed,
expiry), checks whether TLS 1.0 / 1.1 are still accepted, and reads the host name, domain and exact Windows build
from the CredSSP NTLM challenge (or SMB when NLA is off), so end-of-life and BlueKeep-era builds stand out.

Negotiation only — no credentials, no logon attempt, no BlueKeep trigger. Everything is built in; no third-party
package.

Step **20** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `rdp-nla-not-required` | medium | Standard RDP Security or TLS without NLA accepted |
| `rdp-standard-security` | medium | Standard RDP Security (RC4, no server authentication) accepted |
| `rdp-bluekeep-candidate` | high / medium | XP / 2003 / Vista / 2008 / 7 / 2008 R2 build with RDP exposed (high without NLA) |
| `rdp-eol-os` | medium | Other end-of-life Windows with RDP exposed |
| `rdp-old-tls` | low | TLS 1.0 / 1.1 accepted on the RDP listener |
| `rdp-cert-expired` | low | RDP certificate expired |
| `rdp-self-signed` | info | Self-signed RDP certificate (with --report-self-signed) |

## How it works

* Three X.224 Connection Requests with RDP_NEG_REQ: protocols `SSL|HYBRID|HYBRID_EX`, `PROTOCOL_RDP` and
  `PROTOCOL_SSL`. The RDP_NEG_RSP / RDP_NEG_FAILURE answers (e.g. `HYBRID_REQUIRED_BY_SERVER`) decide NLA and
  Standard RDP Security.
* A TLS handshake on the negotiated connection gives the version and the certificate (parsed with a small
  built-in X.509 reader); two more handshakes capped at TLS 1.0 / 1.1 test deprecated versions (where the local
  OpenSSL still allows them).
* With CredSSP, an NTLM NEGOTIATE inside a TSRequest returns the CHALLENGE with host / domain names and the OS
  build; otherwise the SMB challenge on 445 is used. The build is evaluated against the Windows lifecycle table.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/RDPAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/RDPAudit/releases/latest) and `pip install` it. Without installing: `python -m rdpaudit …` from a checkout.

## Usage

```bash
# a subnet
rdpaudit 10.0.0.0/24

# RDP hosts from PortProbe, report files
rdpaudit --from scan.json -o rdp.json -o rdp.md

# RDP on a custom port
rdpaudit 10.0.0.5 --port 3390
```

Example output (from the [test lab](#tested-against)):

```text
HOST        NLA            STANDARD RDP  TLS W/O NLA  TLS      OLD TLS  OS  NAME  CERTIFICATE
----------  -------------  ------------  -----------  -------  -------  --  ----  --------------------------
10.77.0.51  not supported  accepted      accepted     TLSv1.3                     CN=localhost (self-signed)

SEVERITY  TARGET           FINDING
--------  ---------------  -------------------------------------------------
MEDIUM    10.77.0.51:3389  RDP does not require Network Level Authentication
MEDIUM    10.77.0.51:3389  Standard RDP Security accepted
```

### Tool options

| Option | Meaning |
|---|---|
| `--port` | RDP port (default 3389) |
| `--no-smb` | do not read the OS build over SMB when NLA is off |
| `--report-self-signed` | add an info finding for self-signed certificates |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -p 3389 -o scan.json
rdpaudit --from scan.json -o rdp.json
legacywindows --from scan.json      # full end-of-life picture
```

## Safety

Negotiation and TLS handshakes only: no credentials are sent, no logon is attempted and no vulnerability is triggered.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab xrdp server (no NLA, Standard RDP Security and TLS accepted, self-signed certificate); NLA-required and BlueKeep-era cases are covered by unit tests.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | **RDPAudit** | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis / MongoDB / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |

## License

MIT — see [LICENSE](LICENSE).
