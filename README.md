# 🌍 GAIA Shield

**Universal Security + Operations Layer for ORIJINS**

GAIA Shield is the central nervous system for ORIJINS infrastructure. It gives GAIA full operational control of all services — GitHub, Vercel, Stripe, Supabase, Gmail, Calendar, SSH, DNS — while enforcing granular team access controls and maintaining a complete audit trail.

## Architecture

```
┌─────────────────────────────────────────────────┐
│                  GAIA Shield                      │
│                                                   │
│  ┌──────────┐  ┌──────────┐  ┌───────────────┐  │
│  │  Vault   │  │  Access  │  │  Audit Trail  │  │
│  │ (Fernet) │  │  Engine  │  │   (SQLite)    │  │
│  └────┬─────┘  └────┬─────┘  └───────┬───────┘  │
│       │             │               │           │
│  ┌────┴─────────────┴───────────────┴───────┐   │
│  │         Unified Operations API           │   │
│  │          FastAPI :8600                   │   │
│  └────┬─────┬─────┬─────┬─────┬─────┬──────┘   │
│       │     │     │     │     │     │           │
│  GitHub Vercel Stripe Supabase Gmail Calendar  │
│  ─────  ─────  ─────  ──────  ─────  ────────  │
│                                                   │
│  ┌──────────────────────────────────────────┐   │
│  │           Alert System                    │   │
│  │    Anomaly Detection → WhatsApp          │   │
│  └──────────────────────────────────────────┘   │
└─────────────────────────────────────────────────┘
```

## Quick Install

```bash
curl -sL https://raw.githubusercontent.com/orijins-abundance/gaia-shield/main/install.sh | bash
```

Or clone and run locally:

```bash
git clone https://github.com/orijins-abundance/gaia-shield.git ~/gaia-shield
cd ~/gaia-shield
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python server.py
```

## API Endpoints

### Core

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Service health check |
| `/dashboard` | GET | HTML operations dashboard |
| `/docs` | GET | Swagger API docs |

### Vault (Credential Management)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/vault/services` | GET | List configured services |
| `/vault/keys/{service}` | GET | List credential keys for a service |
| `/vault/set` | POST | Store a credential |
| `/vault/delete` | DELETE | Remove a credential |
| `/vault/rotate` | POST | Rotate master encryption key |
| `/vault/health` | GET | Credential health check |

### Service Proxies

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/proxy/github/*` | ANY | GitHub API (repos, PRs, collaborators, etc.) |
| `/proxy/vercel/*` | ANY | Vercel API (deploy, domains, logs, etc.) |
| `/proxy/stripe/*` | ANY | Stripe API (invoices, payments, subscriptions) |
| `/proxy/supabase/*` | ANY | Supabase API (DB queries, migrations, etc.) |
| `/proxy/gmail/*` | ANY | Gmail API (read, draft, send, triage) |
| `/proxy/calendar/*` | ANY | Google Calendar API |

### Operations

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ssh/exec` | POST | Execute commands on remote hosts |
| `/dns/check` | GET | Check DNS records |

### Access Control

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/rules` | GET | List access rules |
| `/rules` | POST | Add/update user role |
| `/rules/block/{user}` | POST | Block a user |
| `/rules/unblock/{user}` | POST | Unblock a user |
| `/rules/{user}` | DELETE | Remove a user |

### Audit & Alerts

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/audit` | GET | Query audit trail |
| `/audit/stats` | GET | Audit statistics |
| `/audit/anomalies` | GET | Anomaly detection results |
| `/alerts` | GET | Recent alerts |
| `/alerts/test` | POST | Test alert system |
| `/alerts/fire` | POST | Fire manual alert |

## Authentication

All requests should include headers:

```
X-User-ID: samba
X-API-Key: (optional, for future use)
```

GAIA itself uses `X-User-ID: gaia` for full bypass of access controls.

## Storing Credentials

```bash
# GitHub
curl -X POST http://localhost:8600/vault/set \
  -H 'Content-Type: application/json' \
  -d '{"service":"github","key":"token","value":"ghp_your_token"}'

# Vercel
curl -X POST http://localhost:8600/vault/set \
  -H 'Content-Type: application/json' \
  -d '{"service":"vercel","key":"token","value":"your_vercel_token"}'

# Stripe
curl -X POST http://localhost:8600/vault/set \
  -H 'Content-Type: application/json' \
  -d '{"service":"stripe","key":"api_key","value":"sk_live_..."}'

# Supabase
curl -X POST http://localhost:8600/vault/set \
  -H 'Content-Type: application/json' \
  -d '{"service":"supabase","key":"default_url","value":"https://xxx.supabase.co"}'

curl -X POST http://localhost:8600/vault/set \
  -H 'Content-Type: application/json' \
  -d '{"service":"supabase","key":"default_service_key","value":"eyJ..."}'

# SSH Keys
curl -X POST http://localhost:8600/vault/set \
  -H 'Content-Type: application/json' \
  -d '{"service":"ssh","key":"key_dgx1","value":"-----BEGIN RSA PRIVATE KEY-----\n..."}'
```

## Using the Proxy

GAIA can now call any service through the shield:

```bash
# List GitHub repos
curl -H "X-User-ID: gaia" http://localhost:8600/proxy/github/user/repos

# Check Vercel deployments
curl -H "X-User-ID: gaia" http://localhost:8600/proxy/vercel/v9/deployments

# SSH to DGX Spark
curl -X POST http://localhost:8600/ssh/exec \
  -H "X-User-ID: gaia" \
  -H "Content-Type: application/json" \
  -d '{"host":"192.168.1.142","command":"nvidia-smi","user":"sambadiagnespark1","port":20023}'
```

## Team Access Control

Roles defined in `config.yaml`:

- **admin** — Full access to ALL services and actions (Samba + GAIA)
- **developer** — GitHub, Vercel, Supabase, SSH (Max, Dylan, Pierre, Ramzi, Léo)
- **viewer** — Read-only on GitHub, Vercel (Tonio, Nikal, Mathieu, Robin)

Blocked users get **zero** access. Add blocked users in config or via `/rules/block/{user}`.

Rate limits:
- admin: 600 req/min
- developer: 120 req/min
- viewer: 30 req/min

## Security

- **Vault**: AES-128-CBC + HMAC via Fernet with PBKDF2 key derivation (600K iterations)
- **Master key**: Stored in `~/.gaia-shield/master.key` (chmod 600) or `GAIA_SHIELD_MASTER_KEY` env var
- **Audit trail**: Every action logged with timestamp, user, service, action, params hash, IP
- **Rate limiting**: Token-bucket per user per minute
- **90-day audit retention**: Auto-cleanup with VACUUM

## File Structure

```
~/gaia-shield/
├── server.py              # Entry point
├── config.yaml             # Server + team configuration
├── requirements.txt        # Python deps
├── install.sh              # One-command installer
├── README.md               # This file
├── vault/
│   └── __init__.py         # Encrypted credential store (Fernet)
├── auth/
│   └── __init__.py         # Access control engine + rate limiter
├── audit/
│   └── __init__.py         # SQLite audit trail + anomaly detection
├── alerts/
│   └── __init__.py         # Alert system with background scanning
├── api/
│   ├── __init__.py         # FastAPI gateway (all endpoints)
│   └── proxies.py          # Service-specific API proxies
├── static/
│   └── dashboard.html      # Real-time ops dashboard
├── templates/
└── tests/
```

## Testing

```bash
# Start the server
cd ~/gaia-shield
source .venv/bin/activate
python server.py &

# Health check
curl http://localhost:8600/health

# Test vault
curl http://localhost:8600/vault/services

# Test rules
curl http://localhost:8600/rules

# Test dashboard
open http://localhost:8600/dashboard
```

## Requirements

- Python 3.11+
- macOS or Linux
- Port 8600 available

---

Built by ORIJINS 🌍 — Creating abundance for all by 2050
