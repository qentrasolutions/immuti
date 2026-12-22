"""S3 conformance and WORM tests with boto3 and restic.

usage: s3_test.py HOST WEBPORT S3PORT SETUPCODE [CREDFILE]
"""
import datetime as dt, hashlib, io, json, os, subprocess, sys, tempfile, time, warnings
import boto3, botocore
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from imt import Api, refused, signed_in, totp

warnings.filterwarnings("ignore")
host, web, s3p, code = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
cred = sys.argv[5] if len(sys.argv) > 5 else None
if cred and os.path.exists(cred):  # already set up, e.g. by vm_setup.py
    api = signed_in(host, web, cred)
    secret = json.load(open(cred))["secret"]
else:
    api = Api(host, web)
    secret = api.setup(code)
    if cred:
        json.dump({"secret": secret, "cookie": api.cookie}, open(cred, "w"))
ok = 0


def check(name, cond=True):
    global ok
    assert cond, name
    ok += 1
    print("ok  ", name)


def client(k, **kw):
    return boto3.client("s3", endpoint_url=f"https://{host}:{s3p}", aws_access_key_id=k["access"], aws_secret_access_key=k["secret"],
                        region_name="us-east-1", verify=False, config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 1}, **kw))


def key(**kw):
    return api("POST", "/keys", {"name": "t", "tenant": "", "buckets": ["*"], "perm": "readwrite", "allow_create": True, "honeypot": False, "disabled": False, "expires_days": 0, **kw})


def bucket(name, **kw):
    api("POST", "/buckets", {"name": name, "object_lock": True, "default_days": 0, "quota": 0, "honeypot": False, "tenant": "", **kw})


now = lambda: dt.datetime.now(dt.timezone.utc)
s3 = client(key())

# --- basics ---
s3.create_bucket(Bucket="lock-one", ObjectLockEnabledForBucket=True)
check("bucket with object lock is versioned", s3.get_bucket_versioning(Bucket="lock-one")["Status"] == "Enabled")
check("lock configuration", s3.get_object_lock_configuration(Bucket="lock-one")["ObjectLockConfiguration"]["ObjectLockEnabled"] == "Enabled")
refused(lambda: s3.put_bucket_versioning(Bucket="lock-one", VersioningConfiguration={"Status": "Suspended"}), "InvalidBucketState")
check("versioning cannot be suspended")
refused(lambda: s3.create_bucket(Bucket="lock-one"), "BucketAlreadyOwnedByYou")
s3.create_bucket(Bucket="plain")
for data in (b"", b"x", os.urandom(300_000)):
    r = s3.put_object(Bucket="plain", Key="a/ä ü+&%.bin", Body=data, Metadata={"m": "1"}, ContentType="text/x")
    g = s3.get_object(Bucket="plain", Key="a/ä ü+&%.bin")
    assert g["Body"].read() == data, "body"
    assert (g["ETag"], g["Metadata"], g["ContentType"]) == ('"' + hashlib.md5(data).hexdigest() + '"', {"m": "1"}, "text/x"), g
check("put and get, special characters, metadata, etag")
check("overwrite on an unversioned bucket keeps one object", len(s3.list_object_versions(Bucket="plain")["Versions"]) == 1)
check("range", s3.get_object(Bucket="plain", Key="a/ä ü+&%.bin", Range="bytes=10-19")["Body"].read() == data[10:20])
check("suffix range", s3.get_object(Bucket="plain", Key="a/ä ü+&%.bin", Range="bytes=-5")["Body"].read() == data[-5:])
refused(lambda: s3.get_object(Bucket="plain", Key="a/ä ü+&%.bin", Range="bytes=999999999-"), "InvalidRange")
refused(lambda: s3.get_object(Bucket="plain", Key="none"), "NoSuchKey")
refused(lambda: s3.put_object(Bucket="plain", Key="a/ä ü+&%.bin", Body=b"", IfNoneMatch="*"), "PreconditionFailed")
check("conditional write")
for algo in ("CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME"):
    try:
        s3.put_object(Bucket="plain", Key="ck", Body=b"hello" * 1000, ChecksumAlgorithm=algo)
        s3.get_object(Bucket="plain", Key="ck", ChecksumMode="ENABLED")["Body"].read()
    except botocore.exceptions.MissingDependencyException:
        print("skip", algo, "(needs awscrt)")
check("checksums")
refused(lambda: s3.put_object(Bucket="plain", Key="bad", Body=b"x", ContentMD5="1B2M2Y8AsgTpgAmY7PhCfg=="), "BadDigest")
refused(lambda: s3.head_object(Bucket="plain", Key="bad"), "404")
check("wrong digest stores nothing")
s3.copy_object(Bucket="plain", Key="copy", CopySource={"Bucket": "plain", "Key": "a/ä ü+&%.bin"})
check("copy", s3.get_object(Bucket="plain", Key="copy")["Body"].read() == data)
s3.put_object_tagging(Bucket="plain", Key="copy", Tagging={"TagSet": [{"Key": "k", "Value": "v w"}]})
check("tags", s3.get_object_tagging(Bucket="plain", Key="copy")["TagSet"] == [{"Key": "k", "Value": "v w"}])
import urllib.request, ssl
url = s3.generate_presigned_url("get_object", Params={"Bucket": "plain", "Key": "copy"}, ExpiresIn=60)
ctx = ssl._create_unverified_context()
check("presigned url", urllib.request.urlopen(url, context=ctx).read() == data)
refused(lambda: urllib.request.urlopen(url.replace("copy", "ck"), context=ctx))
check("changed presigned url refused")

# --- listing against a model ---
s3.create_bucket(Bucket="listing")
names = sorted({f"{a}{b}{c}" for a in ("a", "a/", "a/b/", "b-", "z/") for b in ("", "x", "x/", "\x01", "ü") for c in ("1", "2", "/3")}, key=lambda x: x.encode())
for n in names:
    s3.put_object(Bucket="listing", Key=n, Body=b"")
for prefix in ("", "a", "a/", "a/b/", "zz"):
    for delim in ("", "/"):
        want = []
        for n in names:
            if n.startswith(prefix):
                i = n.find(delim, len(prefix)) if delim else -1
                e = n if i < 0 else n[: i + 1]
                if e not in want:
                    want.append(e)
        for size in (1, 3, 1000):
            for op in ("list_objects_v2", "list_objects"):
                got = []
                for p in s3.get_paginator(op).paginate(Bucket="listing", Prefix=prefix, Delimiter=delim, PaginationConfig={"PageSize": size}):
                    page = [o["Key"] for o in p.get("Contents", [])] + [c["Prefix"] for c in p.get("CommonPrefixes", [])]
                    assert len(page) <= size
                    got += sorted(page, key=lambda x: x.encode())
                assert got == want, (op, prefix, delim, size, got, want)
check(f"listing of {len(names)} keys in all page sizes")
s3.put_bucket_versioning(Bucket="listing", VersioningConfiguration={"Status": "Enabled"})
for i in range(5):
    s3.put_object(Bucket="listing", Key="a/v", Body=b"%d" % i)
s3.delete_object(Bucket="listing", Key="a/v")
refused(lambda: s3.get_object(Bucket="listing", Key="a/v"), "NoSuchKey")
allv = s3.list_object_versions(Bucket="listing", Prefix="a/v")
check("delete marker keeps versions", len(allv["Versions"]) == 5 and allv["DeleteMarkers"][0]["IsLatest"])
paged = [v["VersionId"] for p in s3.get_paginator("list_object_versions").paginate(Bucket="listing", Prefix="a/v", PaginationConfig={"PageSize": 2}) for v in p.get("Versions", [])]
check("version paging", paged == [v["VersionId"] for v in allv["Versions"]])
s3.delete_object(Bucket="listing", Key="a/v", VersionId=allv["DeleteMarkers"][0]["VersionId"])
check("removing the marker restores the object", s3.get_object(Bucket="listing", Key="a/v")["Body"].read() == b"4")

# --- multipart ---
big = os.urandom(23 << 20)
with_lock = {"ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": now() + dt.timedelta(days=1)}
s3.upload_fileobj(io.BytesIO(big), "lock-one", "big", ExtraArgs=dict(with_lock), Config=TransferConfig(multipart_threshold=5 << 20, multipart_chunksize=5 << 20))
h = s3.head_object(Bucket="lock-one", Key="big")
check("multipart upload with lock", h["ObjectLockMode"] == "COMPLIANCE" and h["ETag"].endswith('-5"'))
buf = io.BytesIO()
s3.download_fileobj("lock-one", "big", buf)
check("multipart download", buf.getvalue() == big)
check("range across parts", s3.get_object(Bucket="lock-one", Key="big", Range=f"bytes={(5<<20)-3}-{(10<<20)+7}")["Body"].read() == big[(5 << 20) - 3:(10 << 20) + 8])
u = s3.create_multipart_upload(Bucket="plain", Key="mp")["UploadId"]
p1 = s3.upload_part(Bucket="plain", Key="mp", UploadId=u, PartNumber=1, Body=b"small")
p2 = s3.upload_part_copy(Bucket="plain", Key="mp", UploadId=u, PartNumber=2, CopySource="plain/copy", CopySourceRange="bytes=0-99")
check("list parts", len(s3.list_parts(Bucket="plain", Key="mp", UploadId=u)["Parts"]) == 2)
refused(lambda: s3.complete_multipart_upload(Bucket="plain", Key="mp", UploadId=u, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": p1["ETag"]}, {"PartNumber": 2, "ETag": p2["CopyPartResult"]["ETag"]}]}), "EntityTooSmall")
s3.abort_multipart_upload(Bucket="plain", Key="mp", UploadId=u)
check("abort", not s3.list_multipart_uploads(Bucket="plain").get("Uploads"))

# --- AK-01 / AK-02: compliance lock ---
until = now() + dt.timedelta(days=2)
v = s3.put_object(Bucket="lock-one", Key="job.vbk", Body=b"backup", ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until)["VersionId"]
check("AK-01 object with compliance lock stored", s3.get_object_retention(Bucket="lock-one", Key="job.vbk")["Retention"]["Mode"] == "COMPLIANCE")
A = "AccessDenied"
refused(lambda: s3.delete_object(Bucket="lock-one", Key="job.vbk", VersionId=v), A)
refused(lambda: s3.delete_object(Bucket="lock-one", Key="job.vbk", VersionId=v, BypassGovernanceRetention=True), A)
r = s3.delete_objects(Bucket="lock-one", Delete={"Objects": [{"Key": "job.vbk", "VersionId": v}]})
assert r["Errors"][0]["Code"] == A and not r.get("Deleted")
check("AK-02 delete through the S3 API refused")
ret = lambda m, d: s3.put_object_retention(Bucket="lock-one", Key="job.vbk", VersionId=v, Retention={"Mode": m, "RetainUntilDate": d}, BypassGovernanceRetention=True)
refused(lambda: ret("COMPLIANCE", until - dt.timedelta(hours=1)), A)
refused(lambda: ret("GOVERNANCE", until + dt.timedelta(days=9)), A)
refused(lambda: ret("COMPLIANCE", now() - dt.timedelta(days=1)), A)
check("AK-02 retention cannot be shortened or downgraded")
ret("COMPLIANCE", until + dt.timedelta(days=1))
check("retention can be extended")
s3.put_object(Bucket="lock-one", Key="job.vbk", Body=b"ENCRYPTED BY RANSOMWARE")
check("AK-02 overwrite creates a new version, the old one stays", s3.get_object(Bucket="lock-one", Key="job.vbk", VersionId=v)["Body"].read() == b"backup")
refused(lambda: api("DELETE", f"/buckets/lock-one/objects?key=job.vbk&version={v}"), "locked")
refused(lambda: api("DELETE", "/buckets/lock-one"), "locked")
refused(lambda: s3.delete_bucket(Bucket="lock-one"), "BucketNotEmpty")
check("AK-02 delete through the console API refused")
bv = s3.head_object(Bucket="lock-one", Key="big")["VersionId"]
refused(lambda: s3.delete_object(Bucket="lock-one", Key="big", VersionId=bv), A)
check("AK-02 multipart object locked")
h1 = s3.put_object(Bucket="lock-one", Key="hold", Body=b"1", ObjectLockLegalHoldStatus="ON")["VersionId"]
refused(lambda: s3.delete_object(Bucket="lock-one", Key="hold", VersionId=h1), A)
s3.put_object_legal_hold(Bucket="lock-one", Key="hold", LegalHold={"Status": "OFF"})
s3.delete_object(Bucket="lock-one", Key="hold", VersionId=h1)
check("legal hold")
v = s3.put_object(Bucket="lock-one", Key="short", Body=b"1", ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=now() + dt.timedelta(seconds=4))["VersionId"]
refused(lambda: s3.delete_object(Bucket="lock-one", Key="short", VersionId=v), A)
time.sleep(5.5)
s3.delete_object(Bucket="lock-one", Key="short", VersionId=v)
check("delete works after the lock has expired")
bucket("default-lock", default_days=7)
s3.put_object(Bucket="default-lock", Key="o", Body=b"1")
d = s3.head_object(Bucket="default-lock", Key="o")["ObjectLockRetainUntilDate"] - now()
check("bucket default retention", dt.timedelta(days=6, hours=23) < d <= dt.timedelta(days=7))
api("PATCH", "/buckets/default-lock", {"default_days": 0})
refused(lambda: s3.delete_object(Bucket="default-lock", Key="o", VersionId=s3.head_object(Bucket="default-lock", Key="o")["VersionId"]), A)
check("lowering the default does not touch existing objects")

# --- isolation of keys ---
k2 = client(key(buckets=["plain"], perm="readonly", allow_create=False))
check("only own buckets are listed", [b["Name"] for b in k2.list_buckets()["Buckets"]] == ["plain"])
refused(lambda: k2.get_object(Bucket="lock-one", Key="big"), A)
refused(lambda: k2.put_object(Bucket="plain", Key="n", Body=b""), A)
refused(lambda: k2.create_bucket(Bucket="other-one"), A)
refused(lambda: s3.copy_object(Bucket="plain", Key="n", CopySource="nope/x"), "NoSuchBucket")
wo = client(key(buckets=["plain"], perm="writeonly", allow_create=False))
wo.put_object(Bucket="plain", Key="wo", Body=b"1")
refused(lambda: wo.get_object(Bucket="plain", Key="wo"), A)
refused(lambda: wo.delete_object(Bucket="plain", Key="wo"), A)
check("key permissions")
bad = client({"access": "IMNOPE", "secret": "x"})
refused(lambda: bad.list_buckets(), "InvalidAccessKeyId")

# --- SOSAPI, decoys ---
sos = ".system-d26a9498-cb7c-4a87-a44a-8ae204f5ba6c/"
check("Veeam SOSAPI", b"CapacityInfo" in s3.get_object(Bucket="plain", Key=sos + "capacity.xml")["Body"].read() and b"Immuti" in s3.get_object(Bucket="plain", Key=sos + "system.xml")["Body"].read())
bucket("finance-archive", honeypot=True)
refused(lambda: k2.list_objects_v2(Bucket="finance-archive"), A)
time.sleep(1)
check("decoy bucket raises an alarm", any(e["kind"] == "honeypot" and e["severity"] == "critical" for e in api("GET", "/audit?limit=100")))

# --- restic ---
bucket("restic", object_lock=True)
rk = key(buckets=["restic"], allow_create=False)
with tempfile.TemporaryDirectory() as t:
    src = os.path.join(t, "src")
    os.mkdir(src)
    for i in range(40):
        open(f"{src}/{i}", "wb").write(os.urandom(200_000))
    env = {**os.environ, "AWS_ACCESS_KEY_ID": rk["access"], "AWS_SECRET_ACCESS_KEY": rk["secret"], "RESTIC_PASSWORD": "x", "HOME": t, "NO_PROXY": "*", "no_proxy": "*"}
    base = ["restic", "--insecure-tls", "--no-cache", "-q", "-r", f"s3:https://{host}:{s3p}/restic"]
    for cmd in (["init"], ["backup", src], ["check", "--read-data"], ["restore", "latest", "--target", t + "/out"]):
        r = subprocess.run(base + cmd, env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    assert subprocess.run(["diff", "-r", src, t + "/out" + src]).returncode == 0
check("restic backup, check and restore")

# --- access control of the console ---
other = Api(host, web)
refused(lambda: other("GET", "/status"), "auth")
refused(lambda: other("POST", "/login", {"user": "admin", "password": "wrong"}), "auth")
assert other("POST", "/login", {"user": "admin", "password": "Test-Kennwort-2026"}) == {"need_code": True}
refused(lambda: other("GET", "/status"), "auth")
check("password alone gives no session")
pw = api("POST", "/users", {"name": "auditor", "roles": ["auditor"]})["password"]
e = other("POST", "/login", {"user": "auditor", "password": pw})["enroll"]
other("POST", "/login", {"user": "auditor", "password": pw, "code": totp(e["secret"]), "new_password": "Neues-Kennwort-1"})
other("GET", "/audit?limit=5")
refused(lambda: other("POST", "/keys", {"name": "x", "buckets": ["*"], "perm": "readwrite"}), "forbidden")
refused(lambda: other("DELETE", "/users/admin"), "forbidden")
refused(lambda: api("DELETE", "/users/admin"), "invalid")
third = Api(host, web)
refused(lambda: third("POST", "/login", {"user": "auditor", "password": "Neues-Kennwort-1", "code": totp(e["secret"])}), "auth")
check("roles, forced enrolment, one-time codes")
tok = Api(host, web)
tok.token = api("POST", "/tokens", {"name": "ci", "roles": ["storage"], "days": 1})["token"]
tok("GET", "/buckets")
refused(lambda: tok("GET", "/audit/verify"), "forbidden")
check("API token limited to its roles")
check("audit chain intact", api("GET", "/audit/verify")["ok"])
print(f"\n{ok} checks passed")
