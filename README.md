# Mahan DDNS

**English** · [فارسی](README.fa.md)

A self-hosted web panel and service that checks the server's public IP (IPv4 and IPv6) every few minutes and keeps your A and AAAA records up to date through the Cloudflare API. It also manages every other DNS record in your zones, and gets free Let's Encrypt SSL certificates using DNS records only, with PFX export for Windows.

The panel is available in English and Persian (right-to-left); switch with the button at the top of every page.

![Dashboard](docs/screenshots/dashboard.png)

| SSL certificates (Let's Encrypt) | PFX export for Windows |
|---|---|
| ![SSL certificates](docs/screenshots/certs.png) | ![PFX export](docs/screenshots/pfx.png) |

![DNS management](docs/screenshots/dns.png)

![Users and roles](docs/screenshots/users.png)

<sub>Screenshots use demo data (example.com).</sub>

## Features

- **Cloudflare accounts:** several API tokens, stored encrypted; zones are picked from a list
- **Dynamic DNS:** separate A and AAAA records, created if missing, with proxy (orange cloud) and TTL set per record
- **Public IP detection:** several sources (Cloudflare trace, ipify, icanhazip, ifconfig.co) with voting; only public addresses are accepted
- **Few API calls:** Cloudflare is called only when the IP changes, plus an hourly check that corrects records someone changed by hand
- **DNS management:** shows every record type in a zone and lets you add, edit and delete records; for records under DDNS, changing the IP and deleting are blocked
- **SSL certificates:** Let's Encrypt with DNS validation only (DNS-01). The `_acme-challenge` TXT record is created on Cloudflare and removed afterwards, so no port has to be open. Supports wildcard names, RSA or ECDSA keys, the production or staging server, and automatic renewal (by default 30 days before expiry)
- **Certificate downloads:** password-protected PFX for Windows / IIS (AES-256, or 3DES for Windows Server 2016 and older), ZIP, `fullchain.pem`, `privkey.pem`, `cert.pem` and `chain.pem`. The PEM files are also written to `data/certs/<id>-<domain>/` on the server, so other services can mount them
- **History:** IP changes, record updates, certificates and errors
- **Telegram alerts:** IP changes, certificates, and errors (only when a record newly fails)
- **Two languages:** English and Persian for every page, message, history entry and Telegram alert
- **Users and roles:** admin (everything), operator (records, DNS and certificates) and view only (no changes, no private keys); operators and viewers can be limited to chosen domains; changes are logged with the user name
- **Security:** password login, CSRF protection and login rate limiting

## Cloudflare token

My Profile › API Tokens › Create Token › **Edit zone DNS** template, with the permissions `Zone · DNS · Edit` and `Zone · Zone · Read`. Limit Zone Resources to the domains you need.

## Running

```bash
mkdir -p data && sudo chown 10001 data
DEFAULT_LANG=en docker compose up -d --build
docker logs mahan-ddns   # setup code for the first login
```

The panel listens on port `8140` (set `PORT` to change it). The container uses `network_mode: host` so that it sees the server's real IPv4 and IPv6.

On the first login, enter the setup code (from the container log or `data/setup-code.txt`) and choose the admin username and password.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` / `HOST` | `8140` / `0.0.0.0` | Panel address |
| `TZ` | `Asia/Dubai` | Time zone used for display |
| `DEFAULT_LANG` | `fa` | First language of a new install (`en` or `fa`); later changed in Settings |
| `COOKIE_SECURE` | — | Set to `1` when the panel is behind HTTPS |
| `DDNS_ENC_KEY` | the file `data/secret.key` | Fernet key that encrypts the tokens and certificate private keys in the database |

**Backup:** keep the whole `data/` folder together (the SQLite database and the keys). Without `secret.key` the stored tokens cannot be read. The folder also holds private keys, so store backups safely.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## License

[MIT](LICENSE). The bundled Vazirmatn font has its own license: [SIL OFL](app/static/mahan-theme/fonts/OFL.txt).
