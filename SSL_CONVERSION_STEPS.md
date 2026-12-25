# Converting Windows SSL files for an Ubuntu server (manual OpenSSL steps)

**Starting files (from Windows):**
- `main.cer`: the server certificate
- `intermediate.cer`: the intermediate certificate
- `key.txt`: the private key

**Result:** `fullchain.crt` and `domain.key`, installed for Nginx or Apache.

Copy the three files to the server first (WinSCP or `scp`) into a working folder such as `~/ssl`, and run the commands below from that folder.

---

## 1. Check the certificate format
```bash
head -1 main.cer intermediate.cer
```
- **If it shows `-----BEGIN CERTIFICATE-----`**, the file is already PEM. Just rename it:
  ```bash
  cp main.cer domain.crt
  cp intermediate.cer intermediate.crt
  ```
- **If it shows unreadable characters**, it's DER (binary). Convert it:
  ```bash
  openssl x509 -inform der -in main.cer -out domain.crt
  openssl x509 -inform der -in intermediate.cer -out intermediate.crt
  ```

## 2. Prepare the key
Windows line endings can break the key, so remove them:
```bash
sed 's/\r$//' key.txt > domain.key
head -1 domain.key
```
- **`BEGIN PRIVATE KEY` or `BEGIN RSA PRIVATE KEY`**: the key is ready.
- **`BEGIN ENCRYPTED PRIVATE KEY`**: remove the passphrase so the web server can start without prompting:
  ```bash
  openssl pkey -in domain.key -out domain.key.dec && mv domain.key.dec domain.key
  ```

## 3. Confirm the key matches the certificate
```bash
openssl x509 -noout -pubkey -in domain.crt | sha256sum
openssl pkey -pubout -in domain.key | sha256sum
```
The two hashes **must be identical**. Also check the names and validity dates:
```bash
openssl x509 -noout -subject -issuer -dates -in domain.crt
```

## 4. Build the full chain
The server certificate goes first, then the intermediate:
```bash
cat domain.crt <(echo) intermediate.crt > fullchain.crt
sed -i '/^$/d' fullchain.crt
openssl verify -untrusted intermediate.crt domain.crt
```
The last command should print `domain.crt: OK`.

## 5. Install the files
```bash
sudo cp fullchain.crt /etc/ssl/certs/
sudo cp domain.key /etc/ssl/private/
sudo chmod 600 /etc/ssl/private/domain.key
sudo chown root:root /etc/ssl/private/domain.key
```

## 6. Configure the web server
**Nginx**
```nginx
ssl_certificate     /etc/ssl/certs/fullchain.crt;
ssl_certificate_key /etc/ssl/private/domain.key;
```
```bash
sudo nginx -t && sudo systemctl reload nginx
```

**Apache**
```apache
SSLCertificateFile    /etc/ssl/certs/fullchain.crt
SSLCertificateKeyFile /etc/ssl/private/domain.key
```
```bash
sudo apachectl configtest && sudo systemctl reload apache2
```

**Nginx running in Docker** (for example a container named `nginx`)

Nginx runs inside the container, so you don't need `sudo` or `systemctl`. Point `ssl_certificate` / `ssl_certificate_key` at the paths *inside* the container. To see where the certificate folder is mounted:
```bash
docker inspect nginx --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}'
```
Test the config, then reload only if the test passes:
```bash
docker exec nginx nginx -t
docker exec nginx nginx -s reload
```
From the compose folder you can also run `docker compose exec nginx nginx -s reload`.

If the compose file mounts certificate files one by one (not the whole folder) and you replaced them, the container may still see the old files. In that case restart it instead: `docker compose restart nginx`.

## 7. Test and clean up
```bash
openssl s_client -connect your-domain:443 -servername your-domain </dev/null 2>/dev/null | grep -E "subject=|issuer=|Verify return code"
```
Look for `Verify return code: 0 (ok)`. Then delete `key.txt` and the working copies from your home folder, so the private key isn't left lying around.

---

## Other common conversions
| From → To | Command |
|---|---|
| PEM → DER | `openssl x509 -in cert.crt -outform der -out cert.der` |
| DER → PEM | `openssl x509 -inform der -in cert.cer -out cert.crt` |
| PFX → cert + key | `openssl pkcs12 -in cert.pfx -clcerts -nokeys -out cert.crt` and `openssl pkcs12 -in cert.pfx -nocerts -nodes -out cert.key` |
| PFX → chain | `openssl pkcs12 -in cert.pfx -cacerts -nokeys -out chain.crt` |
| cert + key → PFX | `openssl pkcs12 -export -out cert.pfx -inkey domain.key -in domain.crt -certfile intermediate.crt` |
| PFX for old Windows (2016 and earlier) | add `-legacy` (OpenSSL 3) to the export command above |
| P7B → PEM | `openssl pkcs7 -print_certs -in cert.p7b -out cert.crt` |
| PEM → P7B | `openssl crl2pkcs7 -nocrl -certfile domain.crt -certfile intermediate.crt -out cert.p7b` |
| PKCS#8 key → traditional RSA key | `openssl pkey -in domain.key -traditional -out domain.rsa.key` |
| Encrypt a key | `openssl pkey -in domain.key -aes256 -out domain.enc.key` |

The **SSL Converter** app in this folder does all of the above from a web page. See `README.md`.
