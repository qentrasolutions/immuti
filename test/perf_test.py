"""S3 throughput measurement; every object is read back and compared.

usage: perf_test.py HOST WEBPORT S3PORT CREDFILE [MB] [STREAMS]
"""
import concurrent.futures as cf, hashlib, os, sys, time
import boto3, urllib3
from botocore.config import Config
from imt import signed_in

urllib3.disable_warnings()
host, web, s3p = sys.argv[1], int(sys.argv[2]), sys.argv[3]
mb = int(sys.argv[5]) if len(sys.argv) > 5 else 2048
streams = int(sys.argv[6]) if len(sys.argv) > 6 else 4
api = signed_in(host, web, sys.argv[4])
name = f"perf-{int(time.time())}"
api("POST", "/buckets", {"name": name, "object_lock": True, "default_days": 0, "quota": 0, "honeypot": False, "tenant": ""})
k = api("POST", "/keys", {"name": name, "tenant": "", "buckets": [name], "perm": "readwrite", "allow_create": False, "honeypot": False, "disabled": False, "expires_days": 0})
cl = boto3.client("s3", endpoint_url=f"https://{host}:{s3p}", aws_access_key_id=k["access"], aws_secret_access_key=k["secret"], region_name="us-east-1", verify=False,
                  config=Config(signature_version="s3v4", s3={"addressing_style": "path", "payload_signing_enabled": False}, max_pool_connections=64, request_checksum_calculation="when_required"))
part = os.urandom(8 << 20)
want = hashlib.md5(part).hexdigest()
n = mb // 8


def put(i):
    cl.put_object(Bucket=name, Key=f"o{i:05d}", Body=part)


def get(i):
    assert hashlib.md5(cl.get_object(Bucket=name, Key=f"o{i:05d}")["Body"].read()).hexdigest() == want


for label, fn in (("write", put), ("read", get)):
    t = time.time()
    with cf.ThreadPoolExecutor(streams) as ex:
        list(ex.map(fn, range(n)))
    d = time.time() - t
    print(f"{label}: {n*8} MB in {d:.1f} s = {n*8*1.048576/d:.0f} MB/s ({streams} streams, 8 MB objects)")
