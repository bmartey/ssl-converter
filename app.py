"""SSL Converter - local tool to convert certificates and private keys between formats.

All processing happens in memory. Nothing is written to disk or logged.
"""
import base64
import io
import re
import zipfile
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import ExtensionOID, NameOID
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB

LOCAL_HOSTNAMES = {"localhost", "127.0.0.1"}
MAX_CERTS = 20


class ConvertError(Exception):
    pass


# ---------------------------------------------------------------- parsing ---

def _clean(data: bytes) -> bytes:
    """Strip UTF-8/UTF-16 BOMs and Windows line endings from text files."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        data = data.decode("utf-16").encode("utf-8")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if b"-----BEGIN" in data:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return data


def _pw(value):
    return value.encode() if value else None


def parse_cert_file(name, data, pfx_password):
    """Return (certs, key) found in an uploaded certificate file."""
    data = _clean(data)
    lower = name.lower()

    if lower.endswith((".pfx", ".p12")):
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, _pw(pfx_password))
        except ValueError as e:
            raise ConvertError(f"{name}: could not open PFX/P12 - wrong password or damaged file ({e}).")
        certs = ([cert] if cert else []) + list(extra or [])
        return certs, key

    if b"-----BEGIN PKCS7-----" in data or lower.endswith((".p7b", ".p7c")):
        try:
            if b"-----BEGIN" in data:
                return pkcs7.load_pem_pkcs7_certificates(data), None
            return pkcs7.load_der_pkcs7_certificates(data), None
        except ValueError as e:
            raise ConvertError(f"{name}: not a valid PKCS#7 bundle ({e}).")

    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            return x509.load_pem_x509_certificates(data), None
        except ValueError as e:
            raise ConvertError(f"{name}: invalid PEM certificate ({e}).")

    # Binary DER: try certificate, then PKCS#7
    try:
        return [x509.load_der_x509_certificate(data)], None
    except ValueError:
        pass
    try:
        return pkcs7.load_der_pkcs7_certificates(data), None
    except ValueError:
        pass
    raise ConvertError(f"{name}: not recognised as a certificate (PEM, DER, P7B or PFX).")


def parse_key_file(name, data, password):
    data = _clean(data)
    pw = _pw(password)
    if b"ENCRYPTED" in data and not pw:
        raise ConvertError(f"{name}: the key is encrypted. Enter its passphrase.")
    loaders = []
    if b"-----BEGIN" in data:
        loaders.append(lambda: serialization.load_pem_private_key(data, pw))
    loaders.append(lambda: serialization.load_der_private_key(data, pw))
    last = None
    for load in loaders:
        try:
            return load()
        except (ValueError, TypeError) as e:
            last = e
    raise ConvertError(f"{name}: could not read the private key - wrong passphrase or unsupported format ({last}).")


# ------------------------------------------------------------- analysis ---

def _pub_bytes(obj):
    return obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _cn(name):
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else name.rfc4514_string()


def _issued_by(child, parent):
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:
        return False


def order_chain(certs, key):
    """Return (leaf, intermediates_in_order, roots) after de-duplicating."""
    uniq = {}
    for c in certs:
        uniq[c.fingerprint(hashes.SHA256())] = c
    certs = list(uniq.values())
    if not certs:
        raise ConvertError("No certificates were provided.")

    def is_ca(c):
        try:
            return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            return False

    # the leaf is a non-CA certificate that did not issue any other certificate
    issuers = {c.fingerprint(hashes.SHA256()) for c in certs
               for o in certs if o is not c and _issued_by(o, c)}
    candidates = [c for c in certs
                  if c.fingerprint(hashes.SHA256()) not in issuers and not is_ca(c)]
    candidates = candidates or [c for c in certs if c.fingerprint(hashes.SHA256()) not in issuers] or certs
    leaf = candidates[0]
    if key is not None and len(candidates) > 1:
        kp = _pub_bytes(key)
        leaf = next((c for c in candidates if _pub_bytes(c) == kp), leaf)

    rest = [c for c in certs if c is not leaf]
    chain, current = [], leaf
    while rest:
        parent = next((c for c in rest if _issued_by(current, c)), None)
        if parent is None:
            break
        chain.append(parent)
        rest.remove(parent)
        current = parent
    chain.extend(rest)  # anything unlinked goes at the end

    roots = [c for c in chain if c.subject == c.issuer]
    inters = [c for c in chain if c.subject != c.issuer]
    return leaf, inters, roots


def describe(cert):
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    now = datetime.now(timezone.utc)
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    return {
        "subject": _cn(cert.subject),
        "issuer": _cn(cert.issuer),
        "not_before": nb.strftime("%Y-%m-%d"),
        "not_after": na.strftime("%Y-%m-%d"),
        "days_left": (na - now).days,
        "expired": now > na,
        "sans": sans,
        "serial": format(cert.serial_number, "X"),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
    }


def key_type(key):
    if isinstance(key, rsa.RSAPrivateKey):
        return f"RSA {key.key_size}-bit"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return f"EC {key.curve.name}"
    return type(key).__name__


# ------------------------------------------------------------- outputs ---

PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def pem(cert):
    return cert.public_bytes(PEM)


def build_outputs(sel, base, leaf, inters, roots, key, out_pw, warnings):
    """Build the selected files. Outputs that can't be built are skipped with a warning."""
    files = {}
    sel = set(sel)
    chain_pem = b"".join(pem(c) for c in inters)
    full_pem = pem(leaf) + chain_pem
    needs_key = {"pfx", "pfx_legacy", "combined", "key_pkcs8", "key_trad",
                 "key_der", "key_enc"}
    if key is None and sel & needs_key:
        warnings.append("Skipped key, PFX and combined outputs: no private key was provided.")
        sel -= needs_key
    if not out_pw and sel & {"key_enc", "pfx_legacy"}:
        warnings.append("Skipped encrypted key / legacy PFX: they need an output password.")
        sel -= {"key_enc", "pfx_legacy"}
    if not inters and sel & {"intermediate", "chain"}:
        warnings.append("Skipped intermediate / CA bundle: no intermediate certificate was found.")
        sel -= {"intermediate", "chain"}
    if not roots and "fullchain_root" in sel:
        warnings.append("Skipped 'fullchain with root': no root certificate was uploaded.")
        sel.discard("fullchain_root")

    if "crt" in sel:
        files[f"{base}.crt"] = pem(leaf)
    if "pem" in sel:
        files[f"{base}.pem"] = pem(leaf)
    if "cer_pem" in sel:
        files[f"{base}.cer"] = pem(leaf)
    if "cer_der" in sel:
        files[f"{base}-der.cer"] = leaf.public_bytes(DER)
    if "der" in sel:
        files[f"{base}.der"] = leaf.public_bytes(DER)
    if "intermediate" in sel:
        for i, c in enumerate(inters, 1):
            suffix = "" if len(inters) == 1 else f"-{i}"
            files[f"intermediate{suffix}.crt"] = pem(c)
    if "chain" in sel:
        files[f"{base}.ca-bundle.crt"] = chain_pem
    if "fullchain" in sel:
        files[f"{base}.fullchain.crt"] = full_pem
    if "fullchain_root" in sel:
        files[f"{base}.fullchain-with-root.crt"] = full_pem + b"".join(pem(c) for c in roots)
    if "p7b_pem" in sel:
        files[f"{base}.p7b"] = pkcs7.serialize_certificates([leaf] + inters, PEM)
    if "p7b_der" in sel:
        files[f"{base}-der.p7b"] = pkcs7.serialize_certificates([leaf] + inters, DER)

    if "pfx" in sel:
        enc = (serialization.BestAvailableEncryption(out_pw.encode())
               if out_pw else serialization.NoEncryption())
        files[f"{base}.pfx"] = pkcs12.serialize_key_and_certificates(
            base.encode(), key, leaf, inters or None, enc)
    if "pfx_legacy" in sel:
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder()
               .kdf_rounds(2048)
               .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
               .hmac_hash(hashes.SHA1())
               .build(out_pw.encode()))
        files[f"{base}-legacy.pfx"] = pkcs12.serialize_key_and_certificates(
            base.encode(), key, leaf, inters or None, enc)

    if key is not None:
        nopw = serialization.NoEncryption()
        if "key_pkcs8" in sel:
            files[f"{base}.key"] = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, nopw)
        if "key_trad" in sel:
            files[f"{base}.traditional.key"] = key.private_bytes(
                PEM, serialization.PrivateFormat.TraditionalOpenSSL, nopw)
        if "key_der" in sel:
            files[f"{base}.key.der"] = key.private_bytes(DER, serialization.PrivateFormat.PKCS8, nopw)
        if "key_enc" in sel:
            files[f"{base}.encrypted.key"] = key.private_bytes(
                PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(out_pw.encode()))
        if "combined" in sel:
            files[f"{base}.combined.pem"] = key.private_bytes(
                PEM, serialization.PrivateFormat.PKCS8, nopw) + full_pem

    if not files:
        raise ConvertError("Nothing to produce: choose at least one output format"
                           + (" (" + " ".join(warnings) + ")" if warnings else "."))
    return files


INSTALL_NOTES = """Installing on Ubuntu
====================
sudo cp {base}.fullchain.crt /etc/ssl/certs/
sudo cp {base}.key /etc/ssl/private/
sudo chmod 600 /etc/ssl/private/{base}.key
sudo chown root:root /etc/ssl/private/{base}.key

Nginx:
  ssl_certificate     /etc/ssl/certs/{base}.fullchain.crt;
  ssl_certificate_key /etc/ssl/private/{base}.key;
  sudo nginx -t && sudo systemctl reload nginx

Apache:
  SSLCertificateFile    /etc/ssl/certs/{base}.fullchain.crt
  SSLCertificateKeyFile /etc/ssl/private/{base}.key
  sudo apachectl configtest && sudo systemctl reload apache2

Windows / IIS: import {base}.pfx (or {base}-legacy.pfx on older servers)
via certlm.msc > Personal > Certificates > Import.

Delete this ZIP once the files are installed - it may contain a private key.
"""


# --------------------------------------------------------------- routes ---

@app.before_request
def local_only():
    """Serve only this PC's own page: blocks DNS rebinding and cross-site form posts."""
    if request.host.rsplit(":", 1)[0] not in LOCAL_HOSTNAMES:
        return jsonify({"ok": False, "error": "Forbidden host."}), 403
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin is not None and origin != f"http://{request.host}":
        return jsonify({"ok": False, "error": "Cross-site request refused."}), 403


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/convert")
def convert():
    try:
        certs, key = [], None
        for f in request.files.getlist("certs"):
            if not f or not f.filename:
                continue
            c, k = parse_cert_file(f.filename, f.read(), request.form.get("pfx_password", ""))
            certs.extend(c)
            key = key or k

        if len(certs) > MAX_CERTS:
            raise ConvertError(f"Too many certificates ({len(certs)}). Upload at most {MAX_CERTS}: "
                               "the server certificate and its chain.")

        kf = request.files.get("key")
        if kf and kf.filename:
            key = parse_key_file(kf.filename, kf.read(), request.form.get("key_password", ""))

        leaf, inters, roots = order_chain(certs, key)

        warnings, key_match = [], None
        if key is not None:
            key_match = _pub_bytes(key) == _pub_bytes(leaf)
            if not key_match:
                raise ConvertError("The private key does NOT match the server certificate. "
                                   "Check that you uploaded the key generated with this certificate's CSR.")
        if inters and not _issued_by(leaf, inters[0]):
            warnings.append("The intermediate does not appear to have issued the server certificate.")
        if not inters:
            warnings.append("No intermediate certificate found - most servers need it for a complete chain.")
        if leaf.not_valid_after_utc < datetime.now(timezone.utc):
            warnings.append("The server certificate has EXPIRED.")

        base = request.form.get("basename", "").strip()
        if not base:
            base = _cn(leaf.subject).replace("*.", "wildcard.")
        base = re.sub(r"[^A-Za-z0-9._-]", "_", base) or "certificate"

        files = build_outputs(request.form.getlist("out"), base, leaf, inters, roots, key,
                              request.form.get("out_password", ""), warnings)
        files["INSTALL-NOTES.txt"] = INSTALL_NOTES.format(base=base).encode()

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for n, d in files.items():
                z.writestr(n, d)

        return jsonify({
            "ok": True,
            "leaf": describe(leaf),
            "intermediates": [describe(c) for c in inters],
            "roots": [describe(c) for c in roots],
            "key": key_type(key) if key is not None else None,
            "key_match": key_match,
            "warnings": warnings,
            "files": sorted(files),
            "zip_name": f"{base}-ssl.zip",
            "zip_b64": base64.b64encode(buf.getvalue()).decode(),
        })
    except ConvertError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:  # pragma: no cover
        app.logger.error("convert failed: %s", type(e).__name__)   # the type only: never the files or keys
        return jsonify({"ok": False, "error": "Unexpected error. Check the files and passwords, then try again."}), 500


@app.errorhandler(413)
def too_large(_):
    return jsonify({"ok": False, "error": "Upload too large (5 MB limit)."}), 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
