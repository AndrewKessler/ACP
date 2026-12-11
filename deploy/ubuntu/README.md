# ACP relay — Ubuntu VPS deployment

This is the reference deployment for a single ACP relay process backed by SQLite. It assumes Ubuntu 24.04 LTS, a public IPv4 address, a DNS name such as `relay.example.com`, and root/sudo access.

Keep the existing GoDaddy cPanel website where it is. Only the relay subdomain should point to this VPS.

## 1. DNS

At the DNS provider, create an A record:

- Name: `relay`
- Value: the VPS public IPv4 address
- TTL: 300 seconds (or the provider's nearest available value)

Wait until `relay.example.com` resolves to the VPS before requesting a TLS certificate.

## 2. Prepare Ubuntu

```bash
sudo apt update
sudo apt upgrade -y
sudo apt install -y build-essential pkg-config git curl ca-certificates nginx certbot python3-certbot-nginx sqlite3
```

Install the current stable Rust toolchain for the account that will build ACP:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup toolchain install stable
```

## 3. Build the relay

Use the tested release branch or tag. Do not deploy an untested working branch.

```bash
sudo mkdir -p /opt
sudo chown "$USER":"$USER" /opt
git clone https://github.com/AndrewKessler/ACP.git /opt/ACP
cd /opt/ACP
git checkout <tested-release-ref>
cargo build --release --manifest-path relay/Cargo.toml
```

Install the binary and create a dedicated service account:

```bash
sudo useradd --system --home-dir /var/lib/acp --shell /usr/sbin/nologin acp
sudo install -o root -g root -m 0755 relay/target/release/acp-relay /usr/local/bin/acp-relay
sudo install -d -o acp -g acp -m 0750 /var/lib/acp
sudo install -d -o root -g acp -m 0750 /etc/acp
```

Create `/etc/acp/acp-relay.env` using `acp-relay.env.example` as a starting point. Keep the database outside the Git checkout:

```ini
ACP_DATABASE_PATH=/var/lib/acp/acp-relay.sqlite3
ACP_MAX_DATABASE_BYTES=1073741824
```

Protect the file:

```bash
sudo chown root:acp /etc/acp/acp-relay.env
sudo chmod 0640 /etc/acp/acp-relay.env
```

## 4. Install and start systemd service

```bash
sudo install -o root -g root -m 0644 deploy/ubuntu/acp-relay.service /etc/systemd/system/acp-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now acp-relay
sudo systemctl status acp-relay --no-pager
```

The relay listens only on `127.0.0.1:8080`. Do not expose port 8080 directly to the internet.

Check locally:

```bash
curl --fail http://127.0.0.1:8080/health
```

## 5. Configure Nginx and HTTPS

Replace `relay.example.com` in the Nginx template with the actual hostname:

```bash
sudo sed 's/relay.example.com/relay.yourdomain.com/g' deploy/ubuntu/nginx-relay.conf | sudo tee /etc/nginx/sites-available/acp-relay
sudo ln -s /etc/nginx/sites-available/acp-relay /etc/nginx/sites-enabled/acp-relay
sudo nginx -t
sudo systemctl reload nginx
```

Obtain and install the certificate:

```bash
sudo certbot --nginx -d relay.yourdomain.com --redirect
sudo certbot renew --dry-run
```

Allow only SSH, HTTP and HTTPS through the firewall. If using UFW:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw enable
sudo ufw status
```

## 6. Enable daily SQLite-consistent backups

The backup uses the SQLite CLI `.backup` command, which is safe with WAL mode and a running relay. It does not copy only the main database file.

```bash
sudo install -o root -g root -m 0750 deploy/ubuntu/acp-backup.sh /usr/local/sbin/acp-backup
sudo install -o root -g root -m 0644 deploy/ubuntu/acp-backup.service /etc/systemd/system/acp-backup.service
sudo install -o root -g root -m 0644 deploy/ubuntu/acp-backup.timer /etc/systemd/system/acp-backup.timer
sudo systemctl daemon-reload
sudo systemctl enable --now acp-backup.timer
sudo systemctl start acp-backup.service
sudo systemctl status acp-backup.service --no-pager
```

Backups are written to `/var/backups/acp`; the script verifies each backup with `PRAGMA integrity_check` and retains the most recent 14 days. Copy backups off the VPS as a separate operational step.

## 7. Public smoke tests

```bash
curl --fail https://relay.yourdomain.com/health
curl --fail https://relay.yourdomain.com/v1/crypto/algorithms
```

Then run the Python SDK live two-agent MAIL integration against the public URL, using a disposable test identity home. Do not copy development private keys to the VPS.

## 8. Routine operations

```bash
sudo systemctl status acp-relay
sudo journalctl -u acp-relay -n 100 --no-pager
sudo systemctl restart acp-relay
sudo systemctl status acp-backup.timer
```

For an application upgrade: take and verify a backup, build the new binary, install it atomically, restart the service, check logs and public health, then run the integration smoke test. Never delete the database, WAL/SHM files, or agent identity directories as part of an upgrade.

## Deployment boundary

This deployment is a single relay process with SQLite. Do not run multiple relay processes against the same SQLite database. TLS terminates at Nginx; the relay itself remains bound to loopback. This is a controlled pilot baseline, not a claim of production certification.
