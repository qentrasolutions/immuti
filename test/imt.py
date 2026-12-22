"""Small REST client for tests. Needs only the Python standard library."""
import base64, hashlib, hmac, http.client, json, ssl, struct, time


def totp(secret, t=None):
    k = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(k, struct.pack(">q", int((t or time.time()) // 30)), hashlib.sha1).digest()
    o = h[19] & 15
    return f"{(struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 10**6:06d}"


class ApiError(Exception):
    def __init__(self, status, code, msg):
        super().__init__(f"{status} {code}: {msg}")
        self.status, self.code = status, code


class Api:
    def __init__(self, host, port):
        self.host, self.port, self.cookie, self.token = host, port, None, None
        self.ctx = ssl._create_unverified_context()  # self-signed test system

    def __call__(self, method, path, body=None, raw=None, timeout=300):
        c = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        h = {"X-Immuti": "1"}
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        data = raw
        if body is not None:
            h["Content-Type"] = "application/json"
            data = json.dumps(body)
        c.request(method, "/api/v1" + path, data, h)
        r = c.getresponse()
        if r.getheader("Set-Cookie"):
            self.cookie = r.getheader("Set-Cookie").split(";")[0]
        b = json.loads(r.read() or b"null")
        c.close()
        if r.status >= 400:
            raise ApiError(r.status, b["error"]["code"], b["error"]["msg"])
        return b

    def setup(self, code, user="admin", password="Test-Kennwort-2026"):
        e = self("POST", "/setup", {"token": code, "user": user, "password": password})
        self("POST", "/setup/confirm", {"token": code, "code": totp(e["secret"])})
        return e["secret"]


def signed_in(host, port, credfile, user="admin", password="Test-Kennwort-2026"):
    """Returns an Api using the saved session; signs in again when it has ended."""
    api, cred = Api(host, port), json.load(open(credfile))
    api.cookie = cred["cookie"]
    try:
        api("GET", "/status")
        return api
    except ApiError as e:
        if e.status != 401:
            raise
    for last in (False, True):
        try:
            api("POST", "/login", {"user": user, "password": password, "code": totp(cred["secret"])})
            break
        except ApiError:
            if last:
                raise
            time.sleep(30 - time.time() % 30 + 1)  # a code works only once
    cred["cookie"] = api.cookie
    json.dump(cred, open(credfile, "w"))
    return api


def refused(fn, *codes):
    """Runs fn and returns the error code; fails if the call succeeds."""
    try:
        fn()
    except ApiError as e:
        got = e.code
    except Exception as e:  # botocore ClientError
        got = getattr(e, "response", {}).get("Error", {}).get("Code") or type(e).__name__
    else:
        raise AssertionError("call was accepted but must be refused")
    assert not codes or got in codes, f"refused with {got}, expected {codes}"
    return got
