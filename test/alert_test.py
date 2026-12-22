"""Syslog, webhook and mail alerts against small local receivers.

usage: alert_test.py HOST WEBPORT CREDFILE CERT KEY
CERT must be valid for "localhost" and trusted by the service (SSL_CERT_FILE).
"""
import hashlib, hmac, http.server, socket, ssl, sys, threading, time
from imt import signed_in

host, web, cred, cert, key = sys.argv[1:6]
got = {}
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", 0))


def syslog():
    while True:
        got.setdefault("syslog", []).append(udp.recv(65536).decode())


class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        got["webhook"] = (dict(self.headers), body)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


hook = http.server.HTTPServer(("127.0.0.1", 0), Hook)
hook.socket = ctx.wrap_socket(hook.socket, server_side=True)
smtp = socket.create_server(("127.0.0.1", 0))


def mail():
    c = ctx.wrap_socket(smtp.accept()[0], server_side=True)
    f = c.makefile("rwb", buffering=0)
    f.write(b"220 test\r\n")
    data = False
    text = b""
    while line := f.readline():
        if data:
            if line == b".\r\n":
                got["mail"], data = text.decode(), False
                f.write(b"250 ok\r\n")
            text += line
        elif line.upper().startswith(b"DATA"):
            data = True
            f.write(b"354 go\r\n")
        elif line.upper().startswith(b"QUIT"):
            f.write(b"221 bye\r\n")
            return
        else:
            f.write(b"250 ok\r\n")


for fn in (syslog, hook.serve_forever, mail):
    threading.Thread(target=fn, daemon=True).start()
api = signed_in(host, int(web), cred)
api("PUT", "/alerts/config", {
    "capacity_warn": 80, "capacity_crit": 90, "min_severity": "warning", "syslog": {"addr": f"127.0.0.1:{udp.getsockname()[1]}", "proto": "udp"},
    "webhook": {"url": f"https://localhost:{hook.server_port}/x", "secret": "s3cret"},
    "mail": {"host": "localhost", "port": smtp.getsockname()[1], "tls": "tls", "user": "", "pass": "", "from": "immuti@example.org", "to": "admin@example.org"}})
print(api("POST", "/alerts/test"))
end = time.time() + 10
while time.time() < end and len(got) < 3:
    time.sleep(0.2)
assert set(got) == {"syslog", "webhook", "mail"}, got
h, body = got["webhook"]
sig = [v for k, v in h.items() if "signature" in k.lower()][0]
assert hmac.new(b"s3cret", body, hashlib.sha256).hexdigest() in sig
print("syslog: ", got["syslog"][-1])
print("webhook:", body.decode())
print("mail:   ", got["mail"])
print("\nall three channels work, webhook signature is correct")
