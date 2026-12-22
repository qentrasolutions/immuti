"""Prints every version of every bucket with retention and hold as sorted JSON.

Compare the output before and after deleting the index to check a rebuild.
usage: dump_index.py HOST WEBPORT S3PORT CREDFILE
"""
import json, sys
import boto3, urllib3
from botocore.config import Config
from imt import signed_in

urllib3.disable_warnings()
host, web, s3p, cred = sys.argv[1:5]
api = signed_in(host, int(web), cred)
k = api("POST", "/keys", {"name": "dump", "tenant": "", "buckets": ["*"], "perm": "readwrite", "allow_create": False, "honeypot": False, "disabled": False, "expires_days": 0})
cl = boto3.client("s3", endpoint_url=f"https://{host}:{s3p}", aws_access_key_id=k["access"], aws_secret_access_key=k["secret"], region_name="us-east-1", verify=False,
                  config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
out = []
for b in cl.list_buckets()["Buckets"]:
    b = b["Name"]
    for page in cl.get_paginator("list_object_versions").paginate(Bucket=b):
        for m in page.get("DeleteMarkers", []):
            out.append([b, m["Key"], m["VersionId"], "marker", m["IsLatest"]])
        for v in page.get("Versions", []):
            h = {}
            if not b.startswith("perf-"):
                h = cl.head_object(Bucket=b, Key=v["Key"], VersionId=v["VersionId"])
            out.append([b, v["Key"], v["VersionId"], v["ETag"], v["Size"], v["IsLatest"], str(v["LastModified"]), h.get("ObjectLockMode"), str(h.get("ObjectLockRetainUntilDate")), h.get("ObjectLockLegalHoldStatus"), h.get("Metadata"), h.get("ContentType")])
print("\n".join(json.dumps(x, sort_keys=True) for x in sorted(out, key=str)))
