"""Signed A/B updates on a VM started with vm.sh (F-13).

usage: vm_update.py DIR good NEW.immuti       forged bundles are refused, NEW is installed and kept
       vm_update.py DIR rollback OLD.immuti BROKEN.immuti
OLD is an older signed version, BROKEN one that never becomes healthy.
"""
import base64, io, os, re, sys, tarfile, tempfile, time
from imt import refused, signed_in
from vmsh import run

D, phase, *files = sys.argv[1:]
login = lambda: signed_in("127.0.0.1", 18443, D + "/cred.json")
api = login()
ok = 0


def check(name, cond=True):
    global ok
    assert cond, name
    ok += 1
    print("ok  ", name, flush=True)


def install(f):
    return api("POST", "/update", raw=open(f, "rb"))["version"]


def update():
    return api("GET", "/status")["system"]["update"]


def forged(src, member, change):
    """Copies a bundle and changes one member."""
    out = tempfile.NamedTemporaryFile(suffix=".immuti", dir=D)
    with tarfile.open(src) as a, tarfile.open(out.name, "w") as b:
        for m in a:
            data = a.extractfile(m).read()
            if m.name == member:
                data = change(data)
                m.size = len(data)
            b.addfile(m, io.BytesIO(data))
    return out


def reboot_until(cond, limit):
    global api
    start = time.time()
    api("POST", "/power/reboot")
    time.sleep(10)
    while time.time() - start < limit:
        try:
            api = login()
            if cond(u := update()):
                return u, time.time() - start
        except Exception:
            pass
        time.sleep(3)
    raise AssertionError("timeout")


before = update()
if phase == "good":
    new = files[0]
    ver = re.search(r"(\d+\.\d+\.\d+)", os.path.basename(new))[1]
    flip = lambda d: d[:5000] + bytes([d[5000] ^ 1]) + d[5001:]
    for name, member, change in (("version in the manifest", "manifest.json", lambda d: d.replace(ver.encode(), b"9.9.9")),
                                 ("signature", "manifest.sig", lambda d: base64.b64encode(os.urandom(64))),
                                 ("one bit in the root image", "root.img", flip), ("one bit in the kernel image", f"immuti-{'b' if before['slot'] == 'a' else 'a'}.efi", flip)):
        with forged(new, member, change) as f:
            refused(lambda: install(f.name), "invalid")
        assert not update()["pending"], name
    check("forged bundles are refused (manifest, signature, root image, kernel image)")
    check(f"signed bundle {ver} accepted", install(new) == ver and update()["pending"])
    u, took = reboot_until(lambda u: u["running"] == ver, 180)
    check(f"{ver} runs from slot {u['slot']} after {took:.0f} s, before: {before['running']} in slot {before['slot']}", u["slot"] != before["slot"])
    for _ in range(40):
        esp = run(D + "/shell", "ls /efi/EFI/Linux")[1]
        if f"immuti_{ver}_{u['slot']}.efi" in esp:
            break
        time.sleep(3)
    check("version confirmed after the health check, boot counter removed", f"immuti_{ver}_{u['slot']}.efi" in esp)
else:
    old, broken = files
    refused(lambda: install(old), "invalid")
    check("older signed version is refused")
    v = install(broken)
    u, took = reboot_until(lambda u: u["running"] == before["running"] and not u["pending"] and u.get("message"), 480)
    check(f"broken version {v}: back on {u['running']} after {took:.0f} s without help; {u['message']}")
print(f"\n{ok} checks passed")
