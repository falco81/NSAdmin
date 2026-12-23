"""Builds and checks signed releases in the folder release/.

  release.py keygen DIR        new pair of keys; DIR must be outside the repository
  release.py build --key FILE  package of the version in aerie/__init__.py, signed with the private key
  release.py build --key FILE --new-keys   first release after aerie/release.pub was replaced, older packages are removed
  release.py check             signatures, versions and that no private key is in the repository

Before `build` raise the version in aerie/__init__.py and describe the changes in tools/changes.json."""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from aerie import __version__, release  # noqa: E402

OUT = ROOT / "release"
CONTENT = ["aerie", "deploy", "install.sh", "uninstall.sh", "LICENSE.md", "THIRD-PARTY-NOTICES.md", "tools/MPL-2.0.txt", "tools/grammar_cs.txt"]
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE[ ]KEY-----")


def tracked(*paths) -> list[str]:
    r = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *paths], cwd=ROOT, capture_output=True, check=True)
    return sorted({n for n in r.stdout.decode().split("\0") if n and (ROOT / n).is_file()})


def content() -> dict[str, tuple[bytes, int]]:
    return {n: ((ROOT / n).read_bytes(), 0o755 if n.endswith(".sh") else 0o644) for n in tracked(*CONTENT)}


def no_secrets(files: dict[str, bytes]) -> None:
    for n, b in files.items():
        if SECRET.search(b) or n.endswith((".key", ".pem")):
            sys.exit(f"STOP: {n} looks like a private key")


def outside(p: Path) -> Path:
    p = p.resolve()
    if p == ROOT or ROOT in p.parents:
        sys.exit("STOP: the private key must never be inside the repository")
    return p


def pub_pem(k) -> bytes:
    return k.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


def keygen(a):
    d = outside(Path(a.dir))
    d.mkdir(parents=True, exist_ok=True)
    k = Ed25519PrivateKey.generate()
    for name, b in (("aerie-release-private.pem", k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())),
                    ("aerie-release-public.pem", pub_pem(k.public_key()))):
        with os.fdopen(os.open(d / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(b)
    print(f"Keys are in {d}. Copy the public one to aerie/release.pub, keep the private one offline.")


def build(a):
    pem = outside(Path(a.key)).read_bytes()
    try:
        key = ser.load_pem_private_key(pem, None)
    except TypeError:                                            # protected by a password
        key = ser.load_pem_private_key(pem, getpass.getpass("Password of the key: ").encode())
    if pub_pem(key.public_key()) != Path(release.KEY).read_bytes():
        sys.exit("STOP: this key does not belong to aerie/release.pub")
    notes = json.loads((ROOT / "tools/changes.json").read_text("utf-8")).get(__version__)
    if not notes or not notes.get("en") or not notes.get("cs"):
        sys.exit(f"STOP: describe version {__version__} in tools/changes.json, in English and Czech")
    index = OUT / release.INDEX
    old, last = [], None
    if index.exists():
        last = json.loads(json.loads(index.read_bytes())["signed"])["versions"][0]["version"]
        try:
            old = release.read_index(index.read_bytes())
        except release.ReleaseError:
            if not a.new_keys:
                sys.exit("STOP: older releases were signed with a different key, use --new-keys to start again with the new one")
    if last and release.number(__version__) <= release.number(last):
        sys.exit(f"STOP: version {last} is already released, raise the version in aerie/__init__.py")
    files = content()
    no_secrets({n: b for n, (b, _) in files.items()})
    data = release.pack(files, __version__, key.sign)
    name = release.package_name(__version__)
    text = json.dumps({"product": "aerie", "kind": "index", "versions": [
        {"version": __version__, "released": date.today().isoformat(), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "notes": notes}, *old]},
        ensure_ascii=False, indent=1)
    OUT.mkdir(exist_ok=True)
    if last and not old:                                         # they stay in the history of git
        for p in OUT.glob("nsadmin-*.tar.gz*"):
            p.unlink()
    (OUT / name).write_bytes(data)
    (OUT / (name + ".sig")).write_bytes(key.sign(data))
    index.write_bytes(json.dumps({"signed": text, "signature": base64.b64encode(key.sign(text.encode())).decode()}, ensure_ascii=False, indent=1).encode() + b"\n")
    check(a)


def check(_):
    no_secrets({n: (ROOT / n).read_bytes() for n in tracked()})
    versions = release.read_index((OUT / release.INDEX).read_bytes())
    want = {release.INDEX}
    for v in versions:
        name = release.package_name(v["version"])
        want |= {name, name + ".sig"}
        data = (OUT / name).read_bytes()
        files = release.read_package(data, (OUT / (name + ".sig")).read_bytes(), v["version"])
        no_secrets({n: b for n, (b, _) in files.items()})
        if (len(data), hashlib.sha256(data).hexdigest()) != (v["size"], v["sha256"]):
            sys.exit(f"{name} does not match the list of versions")
        if v is versions[0] and (v["version"] != __version__ or files != content()):
            sys.exit(f"the application differs from the released version {v['version']}, raise the version and build a new release")
    if extra := {p.name for p in OUT.iterdir()} - want:
        sys.exit(f"unsigned files in release/: {', '.join(sorted(extra))}")
    print(f"RELEASE OK, {len(versions)} versions, the newest is {versions[0]['version']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(required=True)
    x = s.add_parser("keygen"); x.add_argument("dir"); x.set_defaults(f=keygen)
    x = s.add_parser("build"); x.add_argument("--key", required=True); x.add_argument("--new-keys", action="store_true"); x.set_defaults(f=build)
    s.add_parser("check").set_defaults(f=check)
    a = p.parse_args()
    a.f(a)
