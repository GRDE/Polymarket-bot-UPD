# Hostinger VPS 2 Deployment Guide (2-Key SSH Tunnel + 2-User Dashboard)

This guide sets up the Polymarket bot on a **Hostinger KVM 2** (Ubuntu 24.04 LTS) with **zero public exposure** of the dashboard port (`3001`) and strict **2-person access** (Alternative B: 2 restricted SSH tunnel keys + 2 scrypt cookie-authenticated dashboard accounts).

---

## 1. Choose a Non-Geoblocked Region

Polymarket CLOB blocks new orders ("Close-Only") from several jurisdictions — including **Germany**, **France**, UK, US, Belgium, Poland, and Singapore (and applies web restrictions in the Netherlands).
- Choose **Lithuania (Vilnius)** in Hostinger hPanel.
- Before funding a wallet, verify **both IPv4 and IPv6** geoblock status directly from the VPS (Hostinger instances can route IPv4 and IPv6 differently):
  ```bash
  curl -4 -s https://polymarket.com/api/geoblock
  curl -6 -s https://polymarket.com/api/geoblock
  curl -i https://clob.polymarket.com/time
  ```
  Both geoblock checks must return `"blocked":false`.

---

## 2. Base OS & Firewall Hardening (Ubuntu 24.04 LTS)

Create a non-root user (`polybot`) and enable UFW allowing **only SSH (22/tcp)**:

```bash
adduser --disabled-password --gecos "" polybot
usermod -aG sudo polybot

ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw enable
ufw status
```

> **Never open port `3001` in UFW.** The dashboard binds to `127.0.0.1:3001` only.

---

## 3. OpenSSH Hardening + Alternative B (2 Separate SSH Tunnel Keys)

### 3.1 SSH Server Config (`/etc/ssh/sshd_config.d/99-hardening.conf`)

```sshconfig
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers polybot
PubkeyAuthentication yes
AllowTcpForwarding local
X11Forwarding no
AllowAgentForwarding no
# Prefer hybrid post-quantum key exchange when OpenSSH >= 9.9 is installed:
# KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

Reload SSH (`sudo systemctl reload ssh`) **after** verifying your own SSH key works.

### 3.2 Two-Key Access in `/home/polybot/.ssh/authorized_keys`

Generate keys locally for each of the 2 users (prefer hardware-backed FIDO2 `ed25519-sk` keys if using YubiKeys, otherwise `ed25519`):

```bash
# On each person's computer:
ssh-keygen -t ed25519 -a 100 -C "polymarket-dash-user"
# (Or with hardware YubiKey:)
# ssh-keygen -t ed25519-sk -O resident -C "polymarket-dash-fido2"
```

Add **two** dedicated tunnel-only keys (or one admin shell key + two restricted tunnel keys) in `/home/polybot/.ssh/authorized_keys`:

```text
# Person 1 (Admin SSH shell key — optional, for deploying/restarting)
ssh-ed25519 AAAA...person1-admin...

# Person 1 (Dashboard tunnel-only key)
restrict,port-forwarding,permitopen="127.0.0.1:3001" ssh-ed25519 AAAA...person1-tunnel...

# Person 2 (Dashboard tunnel-only key — NO shell, NO agent, NO other ports)
restrict,port-forwarding,permitopen="127.0.0.1:3001" ssh-ed25519 AAAA...person2-tunnel...
```

> `restrict` disables PTY, X11, agent forwarding, and port forwarding except what `permitopen="127.0.0.1:3001"` explicitly allows. Person 2 cannot open a shell on the VPS.

### 3.3 Opening the Tunnel from Local PC

Each person runs:

```bash
ssh -N -L 3001:127.0.0.1:3001 polybot@<VPS_IP>
```

Then opens `http://localhost:3001` in their browser (no token in the URL).

---

## 4. Install Node.js 22, Clone & Build

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs git

su - polybot
git clone https://github.com/GRDE/Polymarket-bot-UPD.git polymarket-bot
cd polymarket-bot
npm ci
cd dashboard && npm ci && npm run build && cd ..
```

---

## 5. Generate the 2 Dashboard Users (`DASHBOARD_USERS`)

Generate 2 separate 256-bit keys and scrypt hashes (one `admin`, one `admin` or `readonly`):

```bash
npx tsx scripts/generate-dashboard-user.ts owner admin
npx tsx scripts/generate-dashboard-user.ts partner readonly
```

Put both entries (comma-separated, **max 2 users**) into `.env`:

```env
POLYMARKET_PRIVATE_KEY=0x<dedicated_hot_wallet_key>
POLYGON_RPC_URL=https://polygon-mainnet.g.alchemy.com/v2/<your_key>
CAPITAL_USD=100
DRY_RUN=true

DASHBOARD_HOST=127.0.0.1
DASHBOARD_USERS=owner:admin:scrypt$<salt1>$<hash1>,partner:readonly:scrypt$<salt2>$<hash2>

SMARTMONEY_ENABLED=false
ARBITRAGE_ENABLED=false
DIPARB_ENABLED=false
TREND_ANALYSIS_ENABLED=false
```

Lock down `.env` permissions:

```bash
chmod 600 .env
```

---

## 6. Run as a `systemd` Service

Create `/etc/systemd/system/polymarket-bot.service`:

```ini
[Unit]
Description=Polymarket Trading Bot + Hardened Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=polybot
WorkingDirectory=/home/polybot/polymarket-bot
ExecStart=/usr/bin/npx tsx bot-with-dashboard.ts
Restart=on-failure
RestartSec=10
TimeoutStopSec=20
KillSignal=SIGTERM
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now polymarket-bot
sudo journalctl -u polymarket-bot -f
```
