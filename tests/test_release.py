"""Signatures, packages, the update address and the refusal of anything changed. Uses a key made for the test."""
import base64, functools, hashlib, http.server, io, json, os, sys, tarfile, tempfile, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from aerie import release as r


def refused(f, *a, text=""):
    try: f(*a)
    except r.ReleaseError as e: assert text in str(e), e; return
    raise SystemExit(f"accepted: {f} {str(a)[:200]}")


k, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
with tempfile.TemporaryDirectory() as d:
    r.KEY = d + "/release.pub"
    open(r.KEY, "wb").write(k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    files = {"install.sh": (b"echo hi\n", 0o755), "aerie/__init__.py": (b"x = 1\n", 0o644)}
    p = r.pack(files, "99.0.0", k.sign)
    assert p == r.pack(files, "99.0.0", k.sign) and r.read_package(p, k.sign(p), "99.0.0") == files
    refused(r.read_package, p, other.sign(p), "99.0.0", text="signature")
    refused(r.read_package, p + b"\0", k.sign(p), "99.0.0", text="signature")
    refused(r.read_package, p, b"", "99.0.0", text="signature")
    refused(r.read_package, p, k.sign(p), "99.0.1", text="damaged")
    real, r.folder = r.folder, lambda v: "nsadmin-99.0.0"          # the right folder with another version inside
    refused(r.read_package, p, k.sign(p), "99.0.1", text="different version"); r.folder = real
    # the outside signature is good, but the list inside was signed by somebody else
    q = r.pack(files, "99.0.0", other.sign); refused(r.read_package, q, k.sign(q), "99.0.0", text="signature")
    q = r.pack({"../x": (b"", 0o644)}, "99.0.0", k.sign); refused(r.read_package, q, k.sign(q), "99.0.0", text="damaged")
    assert {n.split("/")[0] for n in tarfile.open(fileobj=io.BytesIO(p)).getnames()} == {"nsadmin-99.0.0"} and r.package_name("1.6.0") == "nsadmin-1.6.0.tar.gz"
    for v in ("1", "1.2", "1.2.3.4", "01.2.3", "1.2.3\n", "../1.2.3", "", None, 5): refused(r.number, v)
    assert r.number("1.10.0") > r.number("1.9.9")
    for v in ("1.4.0", r.__version__): refused(r.stage, v, p, k.sign(p), text="newer")
    for u in ("", "ftp://x/y", "https://", "https://a:b@x/", "https://x/?a", "https://x/ y", "file:///etc", "https://x:99999/", "javascript:1"): refused(r.clean_url, u)
    assert r.clean_url(" https://example.com/aerie/index.json ") == r.clean_url("https://example.com/aerie/") == "https://example.com/aerie"

    def index(vs, key=k, **o):
        t = json.dumps({"product": "aerie", "kind": "index", "versions": vs, **o})
        return json.dumps({"signed": t, "signature": base64.b64encode(key.sign(t.encode())).decode()}).encode()
    v = [{"version": x, "size": len(p), "sha256": hashlib.sha256(p).hexdigest(), "notes": {"en": ["n"]}} for x in ("1.0.0", "99.0.0", "98.0.0")]
    refused(r.read_index, index(v, other), text="signature")
    refused(r.read_index, index(v).replace(b"99.0.0", b"99.0.1"), text="signature")
    for bad in (b"", b"[]", b"<html>", b"{}", index(v, product="x")): refused(r.read_index, bad, text="list of versions")

    www = d + "/www"; os.mkdir(www); w = lambda n, b: open(f"{www}/{n}", "wb").write(b)
    h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=www); http.server.SimpleHTTPRequestHandler.log_message = lambda *a: None
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h); threading.Thread(target=s.serve_forever, daemon=True).start()
    os.environ["no_proxy"] = "127.0.0.1"; url = f"http://127.0.0.1:{s.server_port}"
    refused(r.available, url, text="404")
    w("index.json", index(v)); w("nsadmin-99.0.0.tar.gz", p); w("nsadmin-99.0.0.tar.gz.sig", k.sign(p))
    assert [x["version"] for x in r.available(url)] == ["99.0.0", "98.0.0"] and r.download(url, "99.0.0") == (p, k.sign(p))
    refused(r.download, url, "1.0.0", text="not available"); refused(r.download, url, "98.0.0", text="404")
    w("nsadmin-99.0.0.tar.gz.sig", other.sign(p)); refused(r.download, url, "99.0.0", text="signature")
    w("nsadmin-99.0.0.tar.gz", p + b"\0"); refused(r.download, url, "99.0.0", text="does not match")
    s.shutdown(); refused(r.fetch, "http://127.0.0.1:1/", 10, text="not reachable")
print("RELEASE TEST OK")
