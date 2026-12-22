"""SMB, snapshot and recovery tests with smbclient (AK-06).

usage: smb_test.py HOST WEBPORT CREDFILE [SMBPORT]
CREDFILE is written by s3_test.py.
"""
import json, os, subprocess, sys, tempfile, time
from imt import Api, refused

host, web = sys.argv[1], int(sys.argv[2])
port = sys.argv[4] if len(sys.argv) > 4 else "445"
api = Api(host, web)
api.cookie = json.load(open(sys.argv[3]))["cookie"]
ok = 0


def check(name, cond=True):
    global ok
    assert cond, name
    ok += 1
    print("ok  ", name, flush=True)


def smb(share, user, pw, cmd, proto="SMB3", expect=True, extra=()):
    r = subprocess.run(["smbclient", f"//{host}/{share}", "-p", port, "-U", f"{user}%{pw}", "-m", proto, *extra, "-c", cmd], capture_output=True, text=True)
    out = r.stdout + r.stderr
    good = r.returncode == 0 and "NT_STATUS" not in out
    assert good == expect, f"{cmd}: {out}"
    return out


def share(name, **kw):
    return api("POST", "/shares", {"share": {"name": name, "profile": "wsb", "retention_days": 14, "idle_minutes": 1, "quota": 0, **kw}})


a, b = share("wsb-srv1"), share("wsb-srv2")
time.sleep(1)
t = tempfile.mkdtemp()
data = os.urandom(8 << 20)
open(t + "/disk.vhdx", "wb").write(data)
open(t + "/evil", "wb").write(b"ENCRYPTED")
smb("wsb-srv1", a["user"], a["password"], f"mkdir WindowsImageBackup; cd WindowsImageBackup; put {t}/disk.vhdx disk.vhdx; put {t}/disk.vhdx old.vhdx")
check("write over encrypted SMB3")
smb("wsb-srv1", b["user"], b["password"], "ls", expect=False)
smb("wsb-srv2", a["user"], a["password"], "ls", expect=False)
check("accounts are limited to their own share")
smb("wsb-srv1", a["user"], a["password"], "ls", proto="SMB2_10", expect=False)
smb("wsb-srv1", a["user"], a["password"], "ls", expect=False, extra=["--option=client ntlmv2 auth=no", "--option=client lanman auth=yes", "--option=client use spnego=no"])
smb("wsb-srv1", "", "", "ls", expect=False, extra=["-N"])
check("old dialects, NTLMv1 and guests are refused")
for c in ("cd .zfs", "ls .zfs/snapshot/*", "cd ../.zfs", "mkdir .zfs/snapshot/x"):
    smb("wsb-srv1", a["user"], a["password"], c, expect=False)
check("snapshot directory is not reachable over SMB")

start = time.time()
while not (sn := api("GET", "/shares/wsb-srv1/snapshots")):
    assert time.time() - start < 180, "no automatic snapshot"
    time.sleep(3)
check(f"automatic snapshot after the write phase ({time.time()-start:.0f} s, idle time 1 min)")
check("snapshot is locked", sn[0]["locked"] and sn[0]["name"].startswith("auto-"))

smb("wsb-srv1", a["user"], a["password"], f"cd WindowsImageBackup; put {t}/evil disk.vhdx; del old.vhdx")
check("simulated ransomware changed the live share")
refused(lambda: api("DELETE", f"/shares/wsb-srv1/snapshots/{sn[0]['name']}"), "locked")
refused(lambda: api("PATCH", f"/shares/wsb-srv1/snapshots/{sn[0]['name']}", {"until": "2020-01-01T00:00:00Z"}), "locked")
refused(lambda: api("DELETE", "/shares/wsb-srv1"), "locked")
check("AK-06 snapshot survives deletion attempts")
start = time.time()
r = api("POST", "/recoveries", {"share": "wsb-srv1", "snapshot": sn[0]["name"], "writable": False})
time.sleep(1)
smb(r["name"], r["user"], r["password"], f"cd WindowsImageBackup; get disk.vhdx {t}/r1; get old.vhdx {t}/r2")
took = time.time() - start
assert open(t + "/r1", "rb").read() == data == open(t + "/r2", "rb").read()
check(f"AK-06 recovery share delivers the original data after {took:.1f} s (limit 120 s)", took < 120)
smb(r["name"], r["user"], r["password"], f"cd WindowsImageBackup; put {t}/evil disk.vhdx", expect=False)
smb(r["name"], r["user"], r["password"], "cd WindowsImageBackup; del disk.vhdx", expect=False)
smb(r["name"], a["user"], a["password"], "ls", expect=False)
check("recovery share is read-only and separate from the backup account")
api("DELETE", f"/recoveries/{r['name']}")
smb(r["name"], r["user"], r["password"], "ls", expect=False)
check("recovery share removed")
time.sleep(1)
api("DELETE", "/shares/wsb-srv2")
check("share without locked snapshots can be deleted")
refused(lambda: api("PATCH", "/shares/wsb-srv1", {"share": {"profile": "wsb", "retention_days": 0, "idle_minutes": 1, "quota": 0}}), "invalid")
print(f"\n{ok} checks passed")
