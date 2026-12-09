"""SMBVulnCheck — the well-known unauthenticated SMB server vulnerabilities, tested without exploiting them.

* MS17-010 (EternalBlue / WannaCry): the PeekNamedPipe-on-FID-0 test over an anonymous SMB1 session.
* DoublePulsar: the implant's own Trans2 SESSION_SETUP ping (multiplex ID + 16 means the backdoor answers).
* SMBGhost / SMBleed (CVE-2020-0796, CVE-2020-1206): SMB 3.1.1 compression offered by Windows 10 / Server 1903-1909.
* Samba: the version from the SMB1 NativeLanMan string, against SambaCry, the vfs_fruit and netlogon bugs and the
  supported-release window."""
from __future__ import annotations

import asyncio
import functools
import re
from datetime import date

from . import __version__
from . import _core as core
from . import _ntlminfo as ni
from . import _smb as smb

ALGS = {1: "LZNT1", 2: "LZ77", 3: "LZ77+Huffman", 4: "Pattern_V1", 5: "LZ4"}
GHOST_BUILDS = {18362: "Windows 10 / Server 1903", 18363: "Windows 10 / Server 1909"}

# (cve, title, severity, condition, affected-from, fixed per branch {(major, minor): fixed patch}, oldest-fixed-branch)
SAMBA_CVES = [
    ("CVE-2017-7494", "SambaCry: a writable share lets a client load a shared library (remote code execution)", "critical",
     "needs a share the attacker can write to", (3, 5, 0), {(4, 4): 14, (4, 5): 10, (4, 6): 4}),
    ("CVE-2021-44142", "vfs_fruit heap out-of-bounds read/write (remote code execution as root)", "critical",
     "only where shares use the vfs_fruit module (macOS clients, Time Machine)", (0, 0, 0), {(4, 13): 17, (4, 14): 12, (4, 15): 5}),
    ("CVE-2015-0240", "netlogon server: free of an uninitialised stack pointer (remote code execution as root)", "critical",
     "file servers acting as a classic NT4 domain member / DC with netlogon enabled", (3, 5, 0), {(3, 6): 25, (4, 0): 25, (4, 1): 17}),
]


def samba_version(text: str):
    m = re.search(r"Samba\s+(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def samba_affected(ver: tuple, start: tuple, fixed: dict) -> bool:
    if ver < start:
        return False
    branch = ver[:2]
    if branch in fixed:
        return ver[2] < fixed[branch]
    return branch < max(fixed)      # branches older than every fixed one never got the fix


def samba_latest(today: date) -> int:
    """Samba ships a new 4.x minor every March and September (4.20 in March 2024) and supports the newest three."""
    n = 20 + 2 * (today.year - 2024) + (1 if today.month >= 9 else 0) - (1 if today.month < 3 else 0)
    return max(n, 20)


async def check_host(host: str, args) -> dict | None:
    t = args.timeout
    jobs = {"ntlm": asyncio.to_thread(ni.via_smb, host, 445, t)}
    if not args.no_smb1:
        jobs["smb1"] = asyncio.to_thread(smb.smb1_probe, host, 445, t, not args.no_ms17, not args.no_backdoor)
    if not args.no_compression:
        jobs["neg"] = asyncio.to_thread(negotiate, host, t)
    keys = list(jobs)
    vals = await asyncio.gather(*jobs.values(), return_exceptions=True)
    res = {k: (None if isinstance(v, BaseException) else v) for k, v in zip(keys, vals)}
    chal, s1, neg = res.get("ntlm"), res.get("smb1"), res.get("neg")
    if not chal and not (s1 and s1.supported) and not neg:
        return None
    row = {"host": host, "name": "", "os": "", "build": "", "dialect": "", "compression": "", "smb1": None,
           "ms17_010": "", "doublepulsar": "", "samba": ""}
    if chal:
        d = chal.as_dict()
        row["name"] = d["dns_name"] or d["netbios_name"]
        if chal.version and chal.version[2]:
            row["build"] = "%d.%d.%d" % chal.version
    if neg:
        row["dialect"] = neg.dialect
        row["compression"] = ", ".join(ALGS.get(a, str(a)) for a in neg.compression)
    if s1:
        row["smb1"] = s1.supported
        if s1.supported:
            row["os"] = s1.native_os
            row["ms17_010"] = s1.ms17_010 or ("not tested" if not args.no_ms17 else "")
            dp = s1.extra.get("doublepulsar")
            row["doublepulsar"] = {True: "implant answers", False: "not present", None: ""}.get(dp, "")
            if s1.detail and not row["ms17_010"]:
                row["ms17_010"] = "not tested"
                row["note"] = s1.detail
            sv = samba_version(s1.native_lanman) or samba_version(s1.native_os)
            if sv:
                row["samba"] = "%d.%d.%d" % sv
                row["os"] = s1.native_lanman
    if not row["os"] and chal and chal.version:
        row["os"] = "Samba (NTLM 6.1.0)" if chal.version[2] == 0 else "Windows %d.%d build %d" % chal.version
    return row


def negotiate(host: str, timeout: float):
    with smb.SMB2(host, 445, timeout) as c:
        return c.negotiate([0x0202, 0x0210, 0x0300, 0x0302, 0x0311], compression=True)




def legacy_windows(row: dict) -> str:
    """'2000' / 'XP' / '2003' / 'Vista / 2008' from the SMB1 native OS or the NTLM build ('' for anything newer)."""
    osname = row.get("os") or ""
    build = row.get("build", "")
    try:
        major, minor, b = (int(x) for x in build.split(".")) if build.count(".") == 2 else (0, 0, 0)
    except ValueError:
        major = minor = b = 0
    if (major, minor) == (5, 0) or re.search(r"Windows (5\.0|2000)", osname):
        return "2000"
    if (major, minor) == (5, 1) or re.search(r"Windows (5\.1|XP)", osname):
        return "XP"
    if (major, minor) == (5, 2) or re.search(r"Windows (5\.2|Server 2003|\.NET)", osname):
        return "2003"
    if ((major, minor) == (6, 0) and b in (6000, 6001, 6002, 6003)) or re.search(r"Vista|2008(?! R2)", osname):
        return "Vista / 2008"
    return ""


def findings_for(row: dict, today: date) -> list[core.Finding]:
    host, out = row["host"], []
    legacy = legacy_windows(row)
    if legacy:
        cves = ["MS08-067 (CVE-2008-4250, NetAPI path canonicalisation, Conficker)"]
        if legacy == "Vista / 2008" and row.get("dialect", "").startswith("2.0"):
            cves.append("MS09-050 (CVE-2009-3103, SMBv2 negotiate)")
        if legacy != "Vista / 2008" or row.get("smb1"):
            cves.append("MS17-010 (EternalBlue; tested separately)")
        out.append(core.Finding(host, 445, "smbvuln-legacy-windows", "Windows %s on SMB: MS08-067 class exposure" % legacy,
                                "high" if legacy != "Vista / 2008" else "medium",
                                "%s reports Windows %s (%s). This release is long out of support and its SMB / RPC services carry "
                                "unauthenticated remote code execution bugs: %s. The patch level cannot be read without an "
                                "account and nothing was exploited; on Windows 2000 and unpatched XP / 2003, MS08-067 is reachable "
                                "anonymously through the browser pipe." % (host, legacy, row.get("os") or "build " + row.get("build", ""),
                                                                         "; ".join(cves)),
                                {"os": row.get("os"), "build": row.get("build"), "dialect": row.get("dialect"), "cves": cves},
                                "Retire or isolate the host (dedicated VLAN, no inbound 139/445); if it must stay, confirm "
                                "KB958644 / KB975517 / KB4012598 are installed."))
    if row.get("ms17_010") == "vulnerable":
        out.append(core.Finding(host, 445, "smbvuln-ms17-010", "MS17-010 (EternalBlue) patch missing", "critical",
                                "A PeekNamedPipe transaction on FID 0 over an anonymous SMB1 session returned "
                                "STATUS_INSUFF_SERVER_RESOURCES, the answer of an unpatched SMB1 server: remote code execution "
                                "as SYSTEM without credentials (EternalBlue, WannaCry, NotPetya).",
                                {"test": "PeekNamedPipe FID 0", "status": "0xC0000205", "os": row["os"]},
                                "Install MS17-010 (KB4012598 or any later cumulative update) and disable SMB1."))
    if row.get("doublepulsar") == "implant answers":
        out.append(core.Finding(host, 445, "smbvuln-doublepulsar", "DoublePulsar backdoor answers on SMB", "critical",
                                "The host answered the DoublePulsar Trans2 SESSION_SETUP ping with the multiplex ID raised by 16: "
                                "the kernel implant left by EternalBlue exploitation is running and accepts shellcode from anyone. "
                                "The host is already compromised.", {"test": "Trans2 SESSION_SETUP, MID 65 -> 81", "os": row["os"]},
                                "Treat as an incident: isolate the host, collect memory for analysis, rebuild it and patch MS17-010."))
    build = row.get("build", "")
    b = int(build.rsplit(".", 1)[1]) if build.count(".") == 2 else 0
    if row.get("compression") and b in GHOST_BUILDS:
        out.append(core.Finding(host, 445, "smbvuln-smbghost",
                                "SMBGhost / SMBleed exposure: SMB 3.1.1 compression on %s" % GHOST_BUILDS[b], "high",
                                "%s (build %s) negotiated SMB 3.1.1 compression (%s). On this release, CVE-2020-0796 (remote code "
                                "execution) and CVE-2020-1206 (memory disclosure) sit in the compression code; only the build "
                                "revision (KB4551762, March 2020, or later) tells patched from vulnerable, and the NTLM handshake "
                                "does not carry it." % (GHOST_BUILDS[b], build, row["compression"]),
                                {"build": build, "compression": row["compression"]},
                                "Confirm the update level (18362.720 / 18363.720 or later) or disable compression: "
                                "Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters "
                                "DisableCompression -Type DWORD -Value 1. Better: upgrade off 1903/1909, both out of support."))
    if row.get("samba"):
        ver = tuple(int(x) for x in row["samba"].split("."))
        for cve, title, sev, cond, start, fixed in SAMBA_CVES:
            if samba_affected(ver, start, fixed):
                out.append(core.Finding(host, 445, "smbvuln-samba-" + cve.lower(), "Samba %s: %s" % (row["samba"], cve), sev,
                                        "%s. Samba %s falls in the affected range (fixed in %s). Exploitable %s." % (
                                            title, row["samba"], " / ".join("%d.%d.%d" % (k[0], k[1], v) for k, v in sorted(fixed.items())), cond),
                                        {"version": row["samba"], "cve": cve, "banner": row["os"]},
                                        "Upgrade Samba to a supported release (distribution backports may already carry the fix: "
                                        "check the package changelog)."))
        latest = samba_latest(today)
        if ver[0] < 4 or (ver[0] == 4 and ver[1] < latest - 2):
            out.append(core.Finding(host, 445, "smbvuln-samba-unsupported", "Samba %s is out of upstream support" % row["samba"], "medium",
                                    "Samba supports its three newest 4.x releases (a new one every March and September; about "
                                    "4.%d is current on %s). %s no longer gets upstream security fixes; distributions with long-term "
                                    "support (Ubuntu, RHEL, Debian) may still backport them." % (latest, today.isoformat(), row["samba"]),
                                    {"version": row["samba"], "oldest_supported": "4.%d" % (latest - 2)},
                                    "Upgrade to a supported Samba release, or confirm the distribution still patches this package."))
    return out


async def run(args) -> int:
    today = date.fromisoformat(args.date) if args.date else date.today()
    targets = core.build_targets(args, services=("smb", "microsoft-ds", "netbios-ssn"), ports=(445, 139))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("smbvulncheck", __version__, targets=len(hosts))
    core.info("smbvulncheck: %d host(s)" % len(hosts), args.quiet)
    rows = [r for r in await core.run_all(hosts, functools.partial(check_host, args=args), args.concurrency, args.rate,
                                          not args.quiet, "smb") if r]
    for r in rows:
        report.findings.extend(findings_for(r, today))
    rows.sort(key=lambda r: r["host"])
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("name", "NAME"), ("os", "OS"), ("build", "BUILD"), ("dialect", "DIALECT"), ("compression", "COMPRESSION"),
           ("smb1", "SMB1"), ("ms17_010", "MS17-010"), ("doublepulsar", "DOUBLEPULSAR"), ("samba", "SAMBA")]


def parser():
    p = core.base_parser("smbvulncheck", "Test SMB servers for MS17-010, the DoublePulsar implant, SMBGhost / SMBleed exposure "
                         "and vulnerable Samba releases, without credentials and without exploiting anything.", __version__,
                         epilog="examples:\n  smbvulncheck 10.0.0.0/24\n  smbvulncheck --from portprobe.json -o smbvuln.json\n"
                                "  smbvulncheck 10.0.0.5 --no-backdoor")
    g = p.add_argument_group("checks")
    g.add_argument("--no-smb1", action="store_true", help="skip the SMB1 session (MS17-010, DoublePulsar, Samba version)")
    g.add_argument("--no-ms17", action="store_true", help="skip the MS17-010 test")
    g.add_argument("--no-backdoor", action="store_true", help="skip the DoublePulsar ping")
    g.add_argument("--no-compression", action="store_true", help="skip the SMB 3.1.1 compression negotiate (SMBGhost)")
    g.add_argument("--date", help="judge Samba support as of this date (YYYY-MM-DD), default today")
    p.set_defaults(concurrency=32, timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
