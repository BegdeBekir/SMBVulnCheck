import argparse
import asyncio
import socket
import struct
import threading
from datetime import date

from smbvulncheck import _ntlm as ntlm
from smbvulncheck import _smb as smb
from smbvulncheck import cli


# -- SMB 3.1.1 negotiate contexts ---------------------------------------------------------------------------------

def negotiate_reply(contexts):
    body = b""
    for i, (ctype, data) in enumerate(contexts):
        body += struct.pack("<HHI", ctype, len(data), 0) + data
        if i < len(contexts) - 1:
            body += b"\x00" * ((8 - len(body) % 8) % 8)
    fixed = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0311, len(contexts), b"\x00" * 16, 0, 0, 0, 0, 0, 0, 128, 0, 128)
    msg = b"\xfeSMB" + b"\x00" * 60 + fixed
    return msg + b"\x00" * (128 - len(msg)) + body


def test_parse_contexts_and_compression():
    comp = struct.pack("<HHIHH", 2, 0, 0, 1, 3)
    msg = negotiate_reply([(1, b"\x01\x00\x20\x00\x01\x00" + b"x" * 32), (2, b"\x01\x00\x01\x00"), (3, comp)])
    ctx = smb.parse_contexts(msg)
    assert set(ctx) == {1, 2, 3}
    info = smb.NegotiateInfo("3.1.1", True, False, "", 0, 0, 0, 0, b"", ctx)
    assert info.compression == [1, 3]
    assert smb.NegotiateInfo("3.1.1", True, False, "", 0, 0, 0, 0).compression == []


def test_negotiate_offers_compression(monkeypatch):
    sent = {}

    def fake_send(self, cmd, body, tree_id=0):
        sent["body"] = body
        rb = negotiate_reply([(3, struct.pack("<HHIH", 1, 0, 0, 1))])
        return 0, rb[:64], rb[64:]
    monkeypatch.setattr(smb.SMB2, "_send", fake_send)
    c = smb.SMB2.__new__(smb.SMB2)
    n = c.negotiate([0x0202, 0x0311], compression=True)
    count = struct.unpack_from("<H", sent["body"], 32)[0]
    assert count == 3 and n.compression == [1] and n.dialect == "3.1.1"
    off = struct.unpack_from("<I", sent["body"], 28)[0] - 64
    ctx = sent["body"][off:]
    types = []
    while ctx:
        ctype, ln = struct.unpack_from("<HH", ctx)
        types.append(ctype)
        ctx = ctx[8 + ln:]
        ctx = ctx[(8 - (8 + ln) % 8) % 8:] if ctx else ctx
    assert types == [1, 2, 3]


# -- DoublePulsar ping -------------------------------------------------------------------------------------------

def dp_server(mid_back):
    a, b = socket.socketpair()

    def serve():
        hdr = b.recv(4)
        ln = struct.unpack(">I", hdr)[0]
        req = b""
        while len(req) < ln:
            req += b.recv(ln - len(req))
        assert req[4] == 0x32 and struct.unpack_from("<H", req, 30)[0] == 65
        assert struct.unpack_from("<H", req, 32 + 1 + 28)[0] == 0x000E         # Trans2 subcommand SESSION_SETUP
        resp = bytearray(req[:32]) + b"\x00\x00\x00"
        struct.pack_into("<I", resp, 5, 0xC0000002)
        struct.pack_into("<H", resp, 30, mid_back)
        b.sendall(struct.pack(">I", len(resp)) + bytes(resp))
    threading.Thread(target=serve, daemon=True).start()
    return a


def test_doublepulsar_ping():
    assert smb._doublepulsar_ping(dp_server(81), 2048, 1) is True
    assert smb._doublepulsar_ping(dp_server(65), 2048, 1) is False


# -- Samba versions ----------------------------------------------------------------------------------------------

def test_samba_ranges():
    cry = cli.SAMBA_CVES[0]
    assert cli.samba_affected((4, 6, 3), cry[4], cry[5]) and not cli.samba_affected((4, 6, 4), cry[4], cry[5])
    assert cli.samba_affected((4, 3, 11), cry[4], cry[5]) and not cli.samba_affected((4, 7, 0), cry[4], cry[5])
    assert not cli.samba_affected((3, 4, 0), cry[4], cry[5])
    fruit = cli.SAMBA_CVES[1]
    assert cli.samba_affected((4, 15, 4), fruit[4], fruit[5]) and not cli.samba_affected((4, 16, 0), fruit[4], fruit[5])
    assert cli.samba_version("Samba 4.19.5-Ubuntu") == (4, 19, 5) and cli.samba_version("Windows 5.1") is None


def test_samba_support_window():
    assert cli.samba_latest(date(2024, 3, 10)) == 20 and cli.samba_latest(date(2025, 1, 1)) == 21
    assert cli.samba_latest(date(2026, 12, 9)) == 25
    row = {"host": "h", "samba": "4.23.1", "os": "Samba 4.23.1"}
    assert cli.findings_for(row, date(2026, 12, 9)) == []
    row = {"host": "h", "samba": "4.6.2", "os": "Samba 4.6.2"}
    checks = {f.check for f in cli.findings_for(row, date(2026, 12, 9))}
    assert checks == {"smbvuln-samba-cve-2017-7494", "smbvuln-samba-cve-2021-44142", "smbvuln-samba-unsupported"}


# -- the host check ----------------------------------------------------------------------------------------------

def args(**kw):
    a = argparse.Namespace(no_smb1=False, no_ms17=False, no_backdoor=False, no_compression=False, timeout=1)
    a.__dict__.update(kw)
    return a


def patch(monkeypatch, build=18363, comp=(1,), s1=None):
    chal = ntlm.Challenge(0, b"\x00" * 8, version=(10, 0, build), info={ntlm.AV_NB_COMPUTER: "WS01"})
    monkeypatch.setattr(cli.ni, "via_smb", lambda h, p, t: chal)
    monkeypatch.setattr(cli, "negotiate", lambda h, t: smb.NegotiateInfo("3.1.1", True, False, "", 0, 0, 0, 0, b"",
                                                                         {3: struct.pack("<HHI", len(comp), 0, 0) + b"".join(struct.pack("<H", c) for c in comp)}))
    monkeypatch.setattr(cli.smb, "smb1_probe", lambda *a: s1 or smb.SMB1Info(detail="no common SMB1 dialect"))


def test_smbghost(monkeypatch):
    patch(monkeypatch)
    row = asyncio.run(cli.check_host("10.0.0.5", args()))
    assert row["compression"] == "LZNT1" and row["build"] == "10.0.18363" and row["smb1"] is False
    f = cli.findings_for(row, date(2026, 1, 1))
    assert [x.check for x in f] == ["smbvuln-smbghost"] and "1909" in f[0].title


def test_compression_on_newer_build_is_fine(monkeypatch):
    patch(monkeypatch, build=19045)
    assert cli.findings_for(asyncio.run(cli.check_host("10.0.0.5", args())), date(2026, 1, 1)) == []


def test_eternalblue_and_implant(monkeypatch):
    s1 = smb.SMB1Info(supported=True, native_os="Windows Server 2008 R2 Standard 7601 Service Pack 1", ms17_010="vulnerable",
                      extra={"doublepulsar": True})
    patch(monkeypatch, build=7601, comp=(), s1=s1)
    row = asyncio.run(cli.check_host("10.0.0.6", args()))
    assert row["ms17_010"] == "vulnerable" and row["doublepulsar"] == "implant answers" and row["compression"] == ""
    assert {f.check for f in cli.findings_for(row, date(2026, 1, 1))} == {"smbvuln-ms17-010", "smbvuln-doublepulsar"}


def test_nothing_listening(monkeypatch):
    monkeypatch.setattr(cli.ni, "via_smb", lambda h, p, t: None)
    monkeypatch.setattr(cli.smb, "smb1_probe", lambda *a: smb.SMB1Info(detail="connect: refused"))

    def boom(h, t):
        raise OSError("refused")
    monkeypatch.setattr(cli, "negotiate", boom)
    assert asyncio.run(cli.check_host("10.0.0.7", args())) is None


# --- final pass: legacy Windows (MS08-067 / MS09-050 class) --------------------------------------------------------------
def test_legacy_windows_hints():
    from datetime import date as _d
    row = {"host": "10.0.0.9", "os": "Windows 5.1", "build": "", "dialect": "", "smb1": True}
    f = [x for x in cli.findings_for(row, _d(2026, 12, 1)) if x.check == "smbvuln-legacy-windows"]
    assert f and f[0].severity == "high" and "XP" in f[0].title and any("MS08-067" in c for c in f[0].evidence["cves"])
    row = {"host": "10.0.0.9", "os": "", "build": "6.0.6002", "dialect": "2.0.2", "smb1": False}
    f = [x for x in cli.findings_for(row, _d(2026, 12, 1)) if x.check == "smbvuln-legacy-windows"][0]
    assert f.severity == "medium" and any("MS09-050" in c for c in f.evidence["cves"])
    assert cli.legacy_windows({"os": "Windows Server 2003 3790 Service Pack 2"}) == "2003"
    assert cli.legacy_windows({"os": "Windows Server 2008 R2 Standard 7601 Service Pack 1"}) == ""
    assert cli.legacy_windows({"os": "", "build": "10.0.17763"}) == ""
