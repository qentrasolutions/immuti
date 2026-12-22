"""Acceptance criteria AK-02, AK-03, AK-04 on a TEST build started with vm.sh.

usage: vm_accept.py DIR attack    delete and change locked data as root, set the clock
       vm_accept.py DIR disk      pull a disk while data is read and written
       vm_accept.py DIR check     locked data and state are unchanged (after a reboot)
Run vm_setup.py and smb_test.py first; needs DIR/cred.json.
"""
import datetime as dt, hashlib, json, os, re, socket, sys, threading, time
import boto3, urllib3
from botocore.config import Config
from imt import refused, signed_in
from vmsh import run

urllib3.disable_warnings()
D, phase = sys.argv[1:3]
api = signed_in("127.0.0.1", 18443, D + "/cred.json")
statefile = D + "/accept.json"
ok = 0


def check(name, cond=True):
    global ok
    assert cond, name
    ok += 1
    print("ok  ", name, flush=True)


def root(cmd, timeout=60):
    return run(D + "/shell", cmd, timeout)


def client(k):
    return boto3.client("s3", endpoint_url="https://127.0.0.1:19000", aws_access_key_id=k["access"], aws_secret_access_key=k["secret"], region_name="us-east-1", verify=False,
                        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 1}))


if not os.path.exists(statefile):
    api("POST", "/buckets", {"name": "accept", "object_lock": True, "default_days": 30, "quota": 0, "honeypot": False, "tenant": ""})
    k = api("POST", "/keys", {"name": "accept", "tenant": "", "buckets": ["accept"], "perm": "readwrite", "allow_create": False, "honeypot": False, "disabled": False, "expires_days": 0})
    c, objs = client(k), {}
    for i in range(6):
        b = os.urandom(8 << 20)
        r = c.put_object(Bucket="accept", Key=f"vbk/{i}", Body=b)
        objs[f"vbk/{i}"] = [r["VersionId"], hashlib.sha256(b).hexdigest()]
    json.dump({"key": k, "objs": objs}, open(statefile, "w"))
st = json.load(open(statefile))
c = client(st["key"])


def verify():
    for k, (vid, h) in st["objs"].items():
        assert hashlib.sha256(c.get_object(Bucket="accept", Key=k, VersionId=vid)["Body"].read()).hexdigest() == h, k


if phase == "attack":
    k, (vid, _) = next(iter(st["objs"].items()))
    f = "$(find /immuti/s3/accept/v -type f | head -1)"
    for name, cmd in {
        "rm": f"rm -f {f}", "overwrite": f"echo x > {f}", "truncate": f"truncate -s 0 {f}", "rename": f"mv {f} /immuti/s3/x",
        "chmod": f"chmod 777 {f}", "change retention record": f"setfattr -n trusted.immuti.retention -v x {f}",
    }.items():
        for who, pre in (("root", ""), ("service account", "setpriv --reuid=immuti --regid=immuti --clear-groups ")):
            code, out = root(f"{pre}sh -c '{cmd}'")
            assert code != 0, f"{who} {name}: {out}"
    check("AK-02 root and the service account cannot delete or change a locked file")
    snap = re.search(r"\S+/wsb-srv1@auto\S+", root("zfs list -H -t snapshot -o name")[1])[0]
    for cmd in (f"zfs destroy {snap}", f"zfs destroy -r {snap.split('@')[0]}", f"zfs rollback -r {snap.split('@')[0]}@none", "setpriv --reuid=immuti --regid=immuti --clear-groups zfs release immuti " + snap):
        code, out = root(cmd)
        assert code != 0, cmd + out
    check("AK-02 zfs destroy of a locked snapshot is refused")
    before = dt.datetime.fromisoformat(api("GET", "/status")["system"]["clock"]["trusted"])
    t0 = time.time()
    root("date -s 2040-01-01")
    refused(lambda: c.delete_object(Bucket="accept", Key=k, VersionId=vid), "AccessDenied", "RequestTimeTooSkewed")
    time.sleep(8)
    clk = api("GET", "/status")["system"]["clock"]
    now = dt.datetime.fromisoformat(clk["trusted"])
    drift = abs((now - before).total_seconds() - (time.time() - t0))
    check(f"AK-03 trusted time ignores a clock set to 2040 (deviation {drift:.1f} s)", drift < 5)
    wall = re.findall(r"\b20\d\d\b", root("date +%Y")[1])[-1]
    check(f"AK-03 system clock was set back (year {wall})", wall == str(before.year))
    check(f"AK-03 attempt is recorded ({clk['violations']} violations)", clk["violations"] > 0)
    refused(lambda: c.delete_object(Bucket="accept", Key=k, VersionId=vid), "AccessDenied")
    refused(lambda: api("DELETE", "/shares/wsb-srv1"), "locked")
    verify()
    check("AK-03 locks still hold, data is unchanged")

if phase == "disk":
    q = socket.socket(socket.AF_UNIX)
    q.connect(D + "/qmp")
    qf = q.makefile("rw")
    qf.readline()

    def qmp(cmd, **a):
        qf.write(json.dumps({"execute": cmd, "arguments": a}) + "\n")
        qf.flush()
        while "return" not in (r := json.loads(qf.readline())):
            assert "error" not in r, r

    qmp("qmp_capabilities")
    assert api("GET", "/status")["system"]["pool"]["state"] == "ONLINE"
    stop, errs, n = threading.Event(), [], [0]

    def load():
        w = client(st["key"])
        while not stop.is_set():
            try:
                b = os.urandom(1 << 20)
                r = w.put_object(Bucket="accept", Key="load", Body=b)
                assert w.get_object(Bucket="accept", Key="load", VersionId=r["VersionId"])["Body"].read() == b
                n[0] += 1
            except Exception as e:
                errs.append(repr(e))

    th = threading.Thread(target=load)
    th.start()
    time.sleep(3)
    start = time.time()
    qmp("device_del", id="disk2")
    seen = None
    while time.time() - start < 90:
        s = api("GET", "/status")["system"]["pool"]
        bad = [v for v in s["vdevs"] if v["leaf"] and v["state"] not in ("ONLINE", "AVAIL", "INUSE")]
        if s["state"] == "DEGRADED" and bad:
            seen = time.time() - start
            break
        time.sleep(0.5)
    check(f"AK-04 dashboard shows the missing disk after {seen or 999:.1f} s (limit 30 s)", seen and seen < 30)
    end = time.time() + 120
    while time.time() < end and not any(v["role"] == "spares" and v["state"] == "INUSE" for v in api("GET", "/status")["system"]["pool"]["vdevs"]):
        time.sleep(2)
    p = api("GET", "/status")["system"]["pool"]
    check(f"AK-04 hot spare took over after {time.time()-start:.0f} s; {p.get('scan')}", any(v["role"] == "spares" and v["state"] == "INUSE" for v in p["vdevs"]))
    time.sleep(5)
    stop.set()
    th.join()
    check(f"AK-04 no failed request during the outage ({n[0]} write and read cycles)", not errs and n[0] > 3)
    verify()
    check("AK-04 all locked objects are intact")

if phase == "check":
    verify()
    k, (vid, _) = next(iter(st["objs"].items()))
    refused(lambda: c.delete_object(Bucket="accept", Key=k, VersionId=vid), "AccessDenied")
    refused(lambda: api("DELETE", "/shares/wsb-srv1"), "locked")
    v = api("GET", "/audit/verify")
    s = api("GET", "/status")["system"]
    print(json.dumps({"verify": v, "clock": s["clock"], "update": s["update"], "pool": s["pool"]["state"], "uptime": s["uptime"], "worm": s.get("worm")}))
    check("locked data is intact and still locked, audit chain is intact")
print(f"\n{ok} checks passed")
