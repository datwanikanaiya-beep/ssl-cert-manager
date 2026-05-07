# 🔐 SSL Certificate Manager

A production-grade **Node.js** microservice that automates the full lifecycle of multi-domain (SAN) SSL certificates using the **Let's Encrypt ACME protocol** (RFC 8555).

---

## ✨ Features

- **Multi-domain (SAN) certificates** — one cert for `example.com`, `www.example.com`, `api.example.com`, and more
- **HTTP-01 challenge** — automatic challenge token serving (port 80)
- **DNS-01 challenge** — wildcard certificate support via **Cloudflare** or **AWS Route53**
- **AES-256-GCM encryption** — private keys are never stored in plaintext
- **Auto-renewal scheduler** — daily cron job, renews certs expiring within 30 days
- **REST API** — full CRUD: issue, list, get, download, renew, delete
- **Staging/Production** — test safely on LE staging before going live

---

## 📁 Project Structure

```
dns/
├── src/
│   ├── api/
│   │   ├── routes/
│   │   │   ├── certificates.js   # Main REST API
│   │   │   └── health.js         # Health check
│   │   └── server.js             # Express app
│   ├── acme/
│   │   ├── acmeClient.js         # ACME orchestrator
│   │   ├── challenges/
│   │   │   ├── http01.js         # HTTP-01 handler
│   │   │   └── dns01.js          # DNS-01 handler
│   │   └── providers/
│   │       ├── cloudflare.js     # Cloudflare DNS adapter
│   │       └── route53.js        # AWS Route53 adapter
│   ├── storage/
│   │   ├── encryption.js         # AES-256-GCM encrypt/decrypt
│   │   ├── fsStorage.js          # Local filesystem adapter
│   │   └── storageFactory.js     # Storage backend selector
│   ├── scheduler/
│   │   └── renewalScheduler.js   # Auto-renewal cron
│   ├── utils/
│   │   ├── logger.js             # Winston logger
│   │   └── certParser.js         # X.509 cert metadata parser
│   └── index.js                  # Entry point
├── tests/
│   ├── storage/encryption.test.js
│   └── utils/certParser.test.js
├── certs/                        # Encrypted cert storage (gitignored)
├── logs/                         # Application logs (gitignored)
├── .env.example                  # Config template
└── package.json
```

---

## 🚀 Quick Start

### 1. Install dependencies

```bash
npm install
```

### 2. Configure environment

```bash
cp .env.example .env
```

Edit `.env` with your values:

```bash
# Generate a secure master encryption key
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Minimum required values in `.env`:

```env
ACME_ACCOUNT_EMAIL=you@example.com
MASTER_ENCRYPTION_KEY=<64-char hex from command above>
ACME_ENVIRONMENT=staging
```

### 3. Start the server

```bash
# Development (with auto-reload)
npm run dev

# Production
npm start
```

The server starts on **port 3000** by default.

---

## 🌐 API Reference

### Health Check

```
GET /health
```

### Issue a Certificate

```
POST /api/certificates
Content-Type: application/json

{
  "primaryDomain": "example.com",
  "altNames": ["www.example.com", "api.example.com"],
  "challengeType": "http-01"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "primaryDomain": "example.com",
    "allDomains": ["example.com", "www.example.com", "api.example.com"],
    "validFrom": "2024-01-01T00:00:00.000Z",
    "validTo": "2024-04-01T00:00:00.000Z",
    "daysUntilExpiry": 90,
    "issuer": "R10"
  }
}
```

### List All Certificates

```
GET /api/certificates
```

### Get Certificate Metadata

```
GET /api/certificates/example.com
```

### Download Certificate PEM Files

```
GET /api/certificates/example.com/download
```

Returns `privateKey`, `certificate`, and `chain` as PEM strings.

### Manually Renew a Certificate

```
POST /api/certificates/example.com/renew
```

### Delete a Certificate

```
DELETE /api/certificates/example.com
```

---

## 🔐 Challenge Types

### HTTP-01 (Default)

- Works for standard domain certificates
- Port 80 must be publicly accessible on the server
- Challenge tokens are served automatically at `/.well-known/acme-challenge/:token`

> **Note**: For HTTP-01, ensure your domain's DNS A record points to this server and port 80 is open/proxied.

### DNS-01 (For Wildcards)

Required for wildcard certificates (`*.example.com`). Configure via `.env`:

```env
CHALLENGE_TYPE=dns-01
DNS_PROVIDER=cloudflare        # or route53
DNS_PROPAGATION_WAIT=30        # seconds
```

**Cloudflare:**
```env
CLOUDFLARE_API_TOKEN=your_token_here
# Optional (auto-detected if not set):
CLOUDFLARE_ZONE_ID=your_zone_id
```

**AWS Route53:**
```env
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
AWS_REGION=us-east-1
ROUTE53_HOSTED_ZONE_ID=Z1234ABCDE5678
```

**Wildcard certificate example:**
```json
{
  "primaryDomain": "example.com",
  "altNames": ["*.example.com"],
  "challengeType": "dns-01"
}
```

---

## 🔄 Auto-Renewal

The renewal scheduler runs **daily at midnight** by default.

It:
1. Lists all stored certificates
2. Checks each cert's expiry date
3. Renews any cert expiring within **30 days**
4. Stores the new cert, overwriting the old bundle

Configure via `.env`:

```env
RENEWAL_CRON=0 0 * * *          # Every day at midnight
RENEWAL_THRESHOLD_DAYS=30        # Renew if ≤30 days left
```

---

## 🔒 Security Architecture

| What | How |
|---|---|
| Private keys | AES-256-GCM encrypted before writing to disk |
| Master encryption key | Loaded from env var — never hardcoded |
| ACME account key | Generated once, AES-256-GCM encrypted, persisted |
| API access | Optional Bearer token (`API_KEY` env var) |
| File permissions | `./certs/` directory created with mode `700`; files with `600` |
| Gitignore | `certs/`, `*.pem`, `*.key`, `.env` are all excluded |

---

## 🧪 Running Tests

```bash
npm test
```

Tests cover:
- AES-256-GCM encrypt/decrypt roundtrip
- Tamper detection (auth tag verification)
- Key validation
- Certificate expiry and renewal threshold logic

---

## 🏗️ Production Deployment

### Running on Port 80/443

HTTP-01 challenge requires port 80. Options:

**Option A: Run as root (not recommended)**
```bash
PORT=80 sudo node src/index.js
```

**Option B: Use authbind or setcap (recommended)**
```bash
sudo setcap 'cap_net_bind_service=+ep' $(which node)
PORT=80 node src/index.js
```

**Option C: Nginx reverse proxy (recommended)**

```nginx
server {
    listen 80;
    server_name example.com www.example.com;

    location /.well-known/acme-challenge/ {
        proxy_pass http://localhost:3000;
    }

    location / {
        proxy_pass http://localhost:3000;
    }
}
```

### Switch to Production

Once you've verified everything works on staging:

```env
ACME_ENVIRONMENT=production
```

> ⚠️ **Let's Encrypt rate limits apply in production**: max 50 certificates/domain/week.

### Switching to Production ACME

```bash
# Delete the staging account key so a new production one is generated
rm ./certs/.acme-account.key.enc
```

---

## 📊 Logs

Logs are written to:
- `./logs/combined.log` — all levels
- `./logs/error.log` — errors only
- Console — colorized (dev) or structured (prod)

---

## 🛠️ Environment Variables Reference

| Variable | Required | Default | Description |
|---|---|---|---|
| `MASTER_ENCRYPTION_KEY` | ✅ | — | 64-char hex key for AES-256-GCM |
| `ACME_ACCOUNT_EMAIL` | ✅ | — | Let's Encrypt account email |
| `ACME_ENVIRONMENT` | — | `staging` | `staging` or `production` |
| `CHALLENGE_TYPE` | — | `http-01` | `http-01` or `dns-01` |
| `DNS_PROVIDER` | — | `cloudflare` | `cloudflare` or `route53` |
| `DNS_PROPAGATION_WAIT` | — | `30` | Seconds to wait for DNS propagation |
| `CLOUDFLARE_API_TOKEN` | DNS-01 | — | Cloudflare API token |
| `CLOUDFLARE_ZONE_ID` | — | auto | Cloudflare Zone ID |
| `AWS_ACCESS_KEY_ID` | Route53 | — | AWS credentials |
| `AWS_SECRET_ACCESS_KEY` | Route53 | — | AWS credentials |
| `ROUTE53_HOSTED_ZONE_ID` | Route53 | — | Route53 Zone ID |
| `STORAGE_BACKEND` | — | `fs` | `fs` or `s3` |
| `CERT_STORAGE_DIR` | — | `./certs` | Where to store cert bundles |
| `RENEWAL_CRON` | — | `0 0 * * *` | Cron expression for renewal |
| `RENEWAL_THRESHOLD_DAYS` | — | `30` | Days before expiry to renew |
| `API_KEY` | — | — | Bearer token for API auth |
| `PORT` | — | `3000` | HTTP server port |
| `LOG_LEVEL` | — | `info` | Winston log level |
| `LOG_DIR` | — | `./logs` | Log file directory |
