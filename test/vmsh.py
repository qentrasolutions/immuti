"""Runs one command in the root shell of a TEST build and prints its output.

usage: vmsh.py SOCKET COMMAND [TIMEOUT]
"""
import re, socket, sys, time


def run(path, cmd, timeout=60):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    s.settimeout(timeout)
    tag = f"E{time.time_ns()}"
    s.sendall(f"\n{{ {cmd}\n}} 2>&1 </dev/null; echo {tag[:4]}''{tag[4:]}:$?\n".encode())
    buf = b""
    while not (m := re.search(tag.encode() + rb":(\d+)", buf)):
        buf += s.recv(65536)
    text = buf[: m.start()].decode(errors="replace").replace("\r", "")
    text = "\n".join(l for l in text.split("\n") if tag[:4] + "''" not in l)
    return int(m[1]), text


if __name__ == "__main__":
    code, out = run(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 60)
    print(out)
    sys.exit(code)
