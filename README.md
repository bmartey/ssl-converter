# SSL Converter

[![Tests](https://github.com/bmartey/ssl-converter/actions/workflows/tests.yml/badge.svg)](https://github.com/bmartey/ssl-converter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bmartey/ssl-converter/badge)](https://scorecard.dev/viewer/?uri=github.com/bmartey/ssl-converter)

A small local web app that converts SSL/TLS certificates and private keys between formats. For example: turn the `.cer` files and `.txt` key you were given on Windows into `.crt` + `.key` for Nginx or Apache, build a `.pfx` for IIS or Azure, or a `combined.pem` for HAProxy. It also checks that the key matches the certificate, puts the chain in the right order, and warns about a missing intermediate or an expired certificate.

**Private keys never leave your computer.** Everything is processed in memory. Uploaded files and keys are never written to disk or logged, and the app only answers on `127.0.0.1`.

![SSL Converter after converting an example certificate: the names, expiry dates and fingerprints it read, its warnings, and the files in the ZIP](docs/screenshot-result.jpg)

## Start it
Requires Docker (Docker Desktop on Windows or macOS, or Docker Engine on Linux).

```bash
git clone https://github.com/bmartey/ssl-converter.git
cd ssl-converter
docker compose up -d --build
```

Then open **http://localhost:8097**.

To stop it: `docker compose down`.

### Or run the ready-made image (no clone, no build)
From version 1.0.1, each release is also published as a container image, built, tested and scanned by GitHub Actions:

```bash
docker run -d --name ssl-converter --restart unless-stopped \
  -p 127.0.0.1:8097:8000 --read-only --tmpfs /tmp --security-opt no-new-privileges:true \
  ghcr.io/bmartey/ssl-converter:1.0
```

Then open **http://localhost:8097**. To stop it: `docker rm -f ssl-converter`. The tag `1.0` follows the newest 1.0.x release; use an exact version such as `1.0.1` to stay on one.

To check that an image was built from this repository by its release workflow (needs the [GitHub CLI](https://cli.github.com/)):

```bash
gh attestation verify oci://ghcr.io/bmartey/ssl-converter:1.0 --owner bmartey
```

Each image also carries a signed list of everything inside it (an SBOM, CycloneDX format).

## Use it
1. **Upload** the certificate files. Select the server and intermediate certificates together. Accepted inputs:
   - PEM or DER `.cer`, `.crt`, `.pem`, `.der`
   - `.p7b` bundles
   - a `.pfx` / `.p12`, which already includes the key (enter its password)
2. **Upload the private key**, if you have it separately: PEM or DER, including a key saved as `.txt` on Windows. Enter its passphrase if it's encrypted.
3. **Choose outputs**, or click a preset:

   | Preset | Produces |
   |---|---|
   | Ubuntu Nginx / Apache | `.crt`, `fullchain.crt`, `.key` |
   | Windows / IIS | `.pfx` (key + cert + chain) |
   | HAProxy | `combined.pem` (key + full chain) |
   | Everything | every format; ones that can't be built are skipped with a note |

4. Click **Convert & download ZIP**. The page shows the certificate details (names, issuer, expiry), confirms the key matches the certificate, and warns about a missing intermediate or an expired certificate.

The ZIP also contains `INSTALL-NOTES.txt` with the Nginx, Apache and IIS install steps.

## Output formats
| Option | File | Use |
|---|---|---|
| .crt (PEM) | `name.crt` | Linux, Nginx, Apache |
| .pem | `name.pem` | Same as .crt, different extension |
| .cer (PEM) | `name.cer` | Windows "Base-64 encoded X.509" |
| .cer (DER) | `name-der.cer` | Windows "DER encoded binary X.509" |
| .der | `name.der` | Java, network appliances |
| fullchain.crt | `name.fullchain.crt` | Server + intermediate, recommended for Nginx/Apache |
| intermediate.crt | `intermediate.crt` | The intermediate on its own |
| ca-bundle.crt | `name.ca-bundle.crt` | Intermediates only (Apache `SSLCertificateChainFile`) |
| fullchain with root | `name.fullchain-with-root.crt` | Only if a root was uploaded |
| .p7b (PEM / DER) | `name.p7b` | PKCS#7 bundle for Windows and Tomcat |
| .key (PKCS#8) | `name.key` | `BEGIN PRIVATE KEY`, standard on Linux |
| .key (traditional) | `name.traditional.key` | `BEGIN RSA PRIVATE KEY`, for older software |
| .key.der | `name.key.der` | Binary key |
| encrypted .key | `name.encrypted.key` | Password-protected key |
| .pfx / .p12 | `name.pfx` | Windows, IIS, Azure |
| .pfx (legacy) | `name-legacy.pfx` | Windows Server 2016 and older (3DES) |
| combined.pem | `name.combined.pem` | Key + full chain in one file (HAProxy) |

## Security notes
- The port is bound to `127.0.0.1` only. Don't change it to `0.0.0.0`: private keys pass through this app.
- The container runs as a non-root user with a read-only filesystem.
- Delete downloaded ZIPs once the files are installed, since they can contain an unencrypted private key.

## Files
| File | Purpose |
|---|---|
| `app.py` | Flask app; all conversion uses the Python `cryptography` library |
| `templates/index.html` | The web page |
| `Dockerfile`, `docker-compose.yml` | Container build and run |
| `SSL_CONVERSION_STEPS.md` | Manual OpenSSL steps on Ubuntu, without this app |
| `tests/test_convert.py` | Offline tests with throwaway certificates |

## Tests
Offline, with throwaway certificates made by the test itself:

```bash
docker build -t ssl-converter:test .
docker run --rm --network none --read-only -v "$PWD/tests:/t:ro" --entrypoint python ssl-converter:test -u /t/test_convert.py
```

## Related tools

More small open tools by the same author:

- [AI Memory Starter Kit](https://github.com/bmartey/ai-memory-starter-kit): a memory for your AI coding assistant that lasts between chats
- [External Security Check](https://github.com/bmartey/external-security-check): a read-only outside check of a live website
- [Local Release Pipeline](https://github.com/bmartey/local-release-pipeline): CI, staging and release for small web apps, from your own computer
- [Clean GitHub Copy](https://github.com/bmartey/clean-github-copy): publish a clean, general copy of a private project
- [Secure App Starter](https://github.com/bmartey/secure-app-starter): security standards, an app checklist and passkey sign-in
- [Agent Skills](https://github.com/bmartey/agent-skills): skills that let an AI coding agent run these tools for you
- [Domain Search](https://github.com/bmartey/domain-search): find your hostnames and watch their certificates and uptime

## Contributing and security
See [CONTRIBUTING](.github/CONTRIBUTING.md). Report a security problem privately, as in [SECURITY](.github/SECURITY.md). Never put a real private key in an issue.

## Licence
MIT. See [LICENSE](LICENSE).
