"""First setup of a fresh VM started with vm.sh: administrator and RAIDZ2 pool.

usage: vm_setup.py HOST WEBPORT SETUPCODE CREDFILE
"""
import json, sys, time
from imt import Api

host, web, code, cred = sys.argv[1:5]
api = Api(host, int(web))
start = time.time()
secret = api.setup(code)
disks = {d["serial"]: d for d in api("GET", "/disks") if not d.get("in_use")}
print("free disks:", sorted(disks))
ids = lambda *names: [disks[n]["id"] for n in names]
r = api("POST", "/pool", {"level": "raidz2", "data": ids("HDD1", "HDD2", "HDD3", "HDD4", "HDD5"), "spares": ids("HDD6"), "slog": ids("NVME1", "NVME2"), "cache": [], "special": []})
json.dump({"secret": secret, "cookie": api.cookie, "recovery_key": r["recovery_key"]}, open(cred, "w"))
st = api("GET", "/status")
print(json.dumps(st, indent=1))
print(f"setup took {time.time()-start:.0f} s")
