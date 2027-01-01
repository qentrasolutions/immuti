"""Guided setup, TLS 1.2 switch, certificate and the clients restic and kopia.

usage: connect_test.py HOST WEBPORT S3PORT CREDFILE   (after s3_test.py)
"""
import json, os, shutil, socket, ssl, subprocess, sys, tempfile, time, warnings
import boto3
from botocore.config import Config
from imt import refused, signed_in

warnings.filterwarnings("ignore")
host, web, s3p = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
api = signed_in(host, web, sys.argv[4])
run = f"{int(time.time()) % 10**6}"  # repeatable on the same system
ok = 0


def check(name, cond=True):
    global ok
    assert cond, name
    ok += 1
    print("ok  ", name)


def handshake(version):
    c = ssl._create_unverified_context()
    c.minimum_version = c.maximum_version = version
    with socket.create_connection((host, s3p), 10) as s, c.wrap_socket(s) as t:
        return t.version(), t.cipher()[0]


def connection(name, days, keep, no_purge):
    return api("POST", "/connections", {"name": f"{name}-{run}", "default_days": days, "keep_days": keep, "no_purge": no_purge, "quota": 0})


def client(k):
    return boto3.client("s3", endpoint_url=f"https://{host}:{s3p}", aws_access_key_id=k["access"], aws_secret_access_key=k["secret"],
                        region_name="us-east-1", verify=False, config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))


# --- TLS ---
api("PUT", "/s3/settings", {"tls12": False})
check("TLS 1.3 accepted", handshake(ssl.TLSVersion.TLSv1_3)[0] == "TLSv1.3")
refused(lambda: handshake(ssl.TLSVersion.TLSv1_2))
time.sleep(1)
check("TLS 1.2 refused by default and reported", any(e["kind"] == "s3.tls.old" for e in api("GET", "/audit?limit=50")))
api("PUT", "/s3/settings", {"tls12": True})
v, cipher = handshake(ssl.TLSVersion.TLSv1_2)
check(f"TLS 1.2 after switching it on, without restart ({cipher})", v == "TLSv1.2" and "GCM" in cipher)
check("new clients keep TLS 1.3", handshake(ssl.TLSVersion.TLSv1_3)[0] == "TLSv1.3")
c = ssl._create_unverified_context()
c.maximum_version = ssl.TLSVersion.TLSv1_2
refused(lambda: c.wrap_socket(socket.create_connection((host, web), 10)))
check("console stays on TLS 1.3")
api("PUT", "/s3/settings", {"tls12": False})
refused(lambda: handshake(ssl.TLSVersion.TLSv1_2))
check("TLS 1.2 off again")
refused(lambda: api("POST", "/tls/renew", {"names": ["bad name"]}), "invalid")
api("POST", "/tls/renew", {"names": ["backup.example.test", host]})
t = api("GET", "/tls")
check("certificate for a given name and address", "backup.example.test" in t["names"] and host in t["ips"])

# --- what Veeam gets: an empty lock bucket without default retention ---
k = connection("veeam", 0, 0, False)
s3, b = client(k), k["bucket"]
check("lock bucket without default retention", "Rule" not in s3.get_object_lock_configuration(Bucket=b)["ObjectLockConfiguration"] and s3.get_bucket_versioning(Bucket=b)["Status"] == "Enabled")
check("key sees only its bucket", [x["Name"] for x in s3.list_buckets()["Buckets"]] == [b])
v = s3.put_object(Bucket=b, Key="x", Body=b"1")["VersionId"]
s3.delete_object(Bucket=b, Key="x", VersionId=v)
check("program may purge unlocked versions itself")
refused(lambda: connection("veeam", 0, 0, False), "exists")
check("name taken")

# --- programs without lock support ---
k = connection("generic", 3, 3, True)
s3, b = client(k), k["bucket"]
v = s3.put_object(Bucket=b, Key="x", Body=b"1")["VersionId"]
check("default lock", s3.head_object(Bucket=b, Key="x")["ObjectLockMode"] == "COMPLIANCE")
s3.delete_object(Bucket=b, Key="x")
m = s3.list_object_versions(Bucket=b)["DeleteMarkers"][0]["VersionId"]
refused(lambda: s3.delete_object(Bucket=b, Key="x", VersionId=m), "AccessDenied")
r = s3.delete_objects(Bucket=b, Delete={"Objects": [{"Key": "x", "VersionId": m}, {"Key": "x"}]})
check("key cannot purge versions", len(r["Errors"]) == 1 and len(r["Deleted"]) == 1)
refused(lambda: s3.put_object_lock_configuration(Bucket=b, ObjectLockConfiguration={"ObjectLockEnabled": "Enabled"}), "AccessDenied")
check("key cannot change the default lock", s3.get_object(Bucket=b, Key="x", VersionId=v)["Body"].read() == b"1")

# --- real programs, with certificate validation ---
with tempfile.TemporaryDirectory() as d:
    os.makedirs(d + "/src")
    for i in range(20):
        open(f"{d}/src/{i}", "wb").write(os.urandom(200_000))
    open(d + "/immuti.crt", "w").write(t["pem"])

    def sh(k, *a):
        env = {**os.environ, "HOME": d, "NO_PROXY": host, "no_proxy": host, "AWS_ACCESS_KEY_ID": k["access"], "AWS_SECRET_ACCESS_KEY": k["secret"],
               "RESTIC_PASSWORD": "x", "KOPIA_PASSWORD": "x", "KOPIA_CHECK_FOR_UPDATES": "false"}
        r = subprocess.run(a, env=env, capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, " ".join(a) + "\n" + r.stderr
        return r.stdout

    k = connection("restic", 3, 3, True)
    base = ["restic", "--cacert", d + "/immuti.crt", "--no-cache", "-r", f"s3:https://{host}:{s3p}/{k['bucket']}"]
    sh(k, *base, "init")
    sh(k, *base, "backup", d + "/src")
    os.remove(d + "/src/0")
    sh(k, *base, "backup", d + "/src")
    sh(k, *base, "forget", "--keep-last", "1", "--prune")
    sh(k, *base, "check", "--read-data")
    sh(k, *base, "restore", "latest", "--target", d + "/r")
    subprocess.run(["diff", "-r", d + "/src", d + "/r" + d + "/src"], check=True)
    check("restic: backup, forget, prune, check, restore")
    if shutil.which("rclone"):
        time.sleep(1.1)
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        time.sleep(1.1)
        s3 = client(k)
        for o in s3.list_objects_v2(Bucket=k["bucket"])["Contents"]:  # an attacker with the key
            s3.delete_object(Bucket=k["bucket"], Key=o["Key"])
        sh(k, "rclone", "copy", "--ca-cert", d + "/immuti.crt", "--s3-version-at", at,
           f":s3,provider=Other,env_auth=true,region=us-east-1,endpoint='https://{host}:{s3p}':{k['bucket']}", d + "/copy")
        sh(k, "restic", "--no-cache", "-r", d + "/copy", "restore", "latest", "--target", d + "/r2")
        subprocess.run(["diff", "-r", d + "/src", d + "/r2" + d + "/src"], check=True)
        check("restic: all files deleted with the key, restored from old versions with rclone")
    if shutil.which("kopia"):
        k = connection("kopia", 0, 3, True)
        sh(k, "kopia", "repository", "create", "s3", "--bucket=" + k["bucket"], f"--endpoint={host}:{s3p}", "--region=us-east-1", "--access-key=" + k["access"],
           "--secret-access-key=" + k["secret"], f"--root-ca-pem-path={d}/immuti.crt", "--retention-mode=COMPLIANCE", "--retention-period=72h")
        sh(k, "kopia", "maintenance", "set", "--extend-object-locks=true")
        sh(k, "kopia", "snapshot", "create", d + "/src")
        sh(k, "kopia", "maintenance", "run", "--full")
        sh(k, "kopia", "snapshot", "verify", "--verify-files-percent=100")
        sid = json.loads(sh(k, "kopia", "snapshot", "list", "--json"))[0]["id"]
        sh(k, "kopia", "snapshot", "restore", sid, d + "/k")
        subprocess.run(["diff", "-r", d + "/src", d + "/k"], check=True)
        s3 = client(k)
        p = [o["Key"] for o in s3.list_objects_v2(Bucket=k["bucket"])["Contents"] if o["Key"].startswith("p")]
        check("kopia: backup, maintenance, restore, files locked by kopia", p and all(s3.head_object(Bucket=k["bucket"], Key=x)["ObjectLockMode"] == "COMPLIANCE" for x in p))
print(f"\n{ok} checks passed")
