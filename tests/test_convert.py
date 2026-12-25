"""Offline tests for the SSL converter. Makes a throwaway root, intermediate and server certificate; nothing leaves this machine.

  docker build -t ssl-converter:test .
  docker run --rm --network none --read-only -v "$PWD/tests:/t:ro" --entrypoint python ssl-converter:test -u /t/test_convert.py
"""
import base64
import secrets
import io
import sys
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/app")
from cryptography import x509                                      # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization    # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec            # noqa: E402
from cryptography.x509.oid import NameOID                           # noqa: E402

import app as converter                                             # noqa: E402

FAILS = []


def ok(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        FAILS.append(label)


def make(cn, issuer_cert=None, issuer_key=None, ca=False, days=90):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name)
         .issuer_name(issuer_cert.subject if issuer_cert else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    return b.sign(issuer_key or key, hashes.SHA256()), key


root, root_key = make("Test Root CA", ca=True)
inter, inter_key = make("Test Intermediate CA", root, root_key, ca=True)
leaf, leaf_key = make("www.example.com", inter, inter_key)
pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
der = lambda c: c.public_bytes(serialization.Encoding.DER)
key_pem = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption())
OUTS = ["crt", "pem", "cer_pem", "cer_der", "der", "fullchain", "intermediate", "chain", "fullchain_root",
        "p7b_pem", "p7b_der", "key_pkcs8", "key_trad", "key_der", "key_enc", "pfx", "pfx_legacy", "combined"]
client = converter.app.test_client()
PW = secrets.token_urlsafe(12)   # made fresh each run


def post(files, key=None, outs=OUTS, host="localhost", **form):
    data = {"certs": [(io.BytesIO(b), n) for n, b in files], "out": outs, **form}
    if key:
        data["key"] = (io.BytesIO(key[1]), key[0])
    return client.post("/convert", data=data, content_type="multipart/form-data", base_url=f"http://{host}")


# Full set: DER server cert (as Windows gives it), PEM intermediate and root, key saved as .txt with Windows line endings
r = post([("main.cer", der(leaf)), ("intermediate.cer", pem(inter)), ("root.cer", pem(root))],
         key=("key.txt", key_pem.replace(b"\n", b"\r\n")), out_password=PW)
j = r.get_json()
ok(r.status_code == 200 and j["ok"], "converts a full set")
ok(j.get("key_match") is True, "the key matches the certificate")
names = set(j.get("files", []))
for want in ("www.example.com.crt", "www.example.com.fullchain.crt", "www.example.com.key", "www.example.com.pfx",
             "www.example.com.combined.pem", "intermediate.crt", "INSTALL-NOTES.txt"):
    ok(want in names, f"output {want}")
z = zipfile.ZipFile(io.BytesIO(base64.b64decode(j["zip_b64"])))
full = z.read("www.example.com.fullchain.crt")
ok(full.count(b"BEGIN CERTIFICATE") == 2 and full.startswith(pem(leaf)), "full chain is server then intermediate")
from cryptography.hazmat.primitives.serialization import pkcs12   # noqa: E402
k, c, extra = pkcs12.load_key_and_certificates(z.read("www.example.com.pfx"), PW.encode())
ok(c.subject == leaf.subject and len(extra) >= 1, "PFX holds the certificate and chain")
ok(j["warnings"] == [] or all("EXPIRED" not in w for w in j["warnings"]), "no expiry warning for a valid certificate")

# Certificate only: key outputs are skipped with a note
j = post([("main.crt", pem(leaf))], outs=["crt", "pfx"]).get_json()
ok(j["ok"] and any("no private key" in w for w in j["warnings"]), "key outputs skipped without a key")
ok(any("intermediate" in w.lower() for w in j["warnings"]), "warns about a missing intermediate")

# A key from another certificate is refused
other, other_key = make("other.example.com", inter, inter_key)
okey = other_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
r = post([("main.crt", pem(leaf))], key=("other.key", okey))
ok(r.status_code == 400 and "does NOT match" in r.get_json()["error"], "a mismatched key is refused")

# Expired certificate is flagged
old, _ = make("old.example.com", inter, inter_key, days=-1)
j = post([("old.crt", pem(old))], outs=["crt"]).get_json()
ok(any("EXPIRED" in w for w in j["warnings"]), "an expired certificate is flagged")

# Not a certificate
r = post([("notes.txt", b"hello")], outs=["crt"])
ok(r.status_code == 400, "a file that isn't a certificate is refused")

# Only this PC: another host name or another site's form is refused
ok(post([("main.crt", pem(leaf))], host="evil.example").status_code == 403, "a foreign Host header is refused")
r = client.post("/convert", data={}, headers={"Origin": "http://evil.example"}, base_url="http://localhost")
ok(r.status_code == 403, "a cross-site form post is refused")

print(f"\n{len(FAILS)} failed" if FAILS else "\nALL PASSED")
sys.exit(1 if FAILS else 0)
