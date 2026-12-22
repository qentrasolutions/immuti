"""Local console on ttyS0 of a VM: network setup, checks and administrator reset.

usage: tui_test.py DIR
"""
import re, socket, sys, time
from imt import Api

s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1] + "/tui")
s.settimeout(1)


def talk(text, want, limit=40):
    if text is not None:
        s.sendall(text.encode() + b"\r")
    buf, end = "", time.time() + limit
    while time.time() < end:
        try:
            buf += s.recv(65536).decode(errors="replace")
        except TimeoutError:
            pass
        if want in buf:
            print("ok  ", want)
            return buf
    raise AssertionError(f"no {want!r} in {buf!r}")


talk("", "Auswahl:")
print(talk("2", "Weiter mit Enter")[-400:])
talk("", "Auswahl:")
talk("1", "Hostname")
talk("backup01", "Schnittstellen (mehrere")
talk("", "DHCP")
talk("n", "Adresse mit")
talk("999.1.1.1/24", "Gateway")
talk("", "MTU")
talk("", "DNS")
talk("", "bernehmen?")
talk("j", "Nicht")
talk("", "Auswahl:")
talk("1", "Hostname")
talk("backup01", "Schnittstellen (mehrere")
talk("", "DHCP")
talk("j", "MTU")
talk("", "DNS")
talk("", "bernehmen?")
talk("j", "bernommen.")
talk("", "Auswahl:")
talk("3", "JA eingeben")
talk("JA", "Weiter mit Enter")
code = re.search(r"[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}", talk("", "Auswahl:"))[0]
Api("127.0.0.1", 18443).setup(code, user="notfall")
print("ok   one-time code creates a new administrator")
s.sendall(b"\x03\x04\x1a\r")
talk("", "Auswahl:")
print("ok   Ctrl-C, Ctrl-D and Ctrl-Z do not lead out of the menu")
