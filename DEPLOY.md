# NetGuard License Server — Deployment Guide

## What's in this package

```
license-server/
├── server.py          ← FastAPI license server (backend)
├── admin.html         ← Admin dashboard (your eyes only)
├── license_client.py  ← Drop into NetGuard backend
├── requirements.txt   ← Python dependencies
├── Procfile           ← Railway start command
├── railway.toml       ← Railway config
└── .gitignore
```

---

## Step 1 — Push to GitHub

```bash
cd license-server
git init
git add .
git commit -m "NetGuard license server"
git remote add origin https://github.com/YOUR_USERNAME/netguard-license
git push -u origin main
```

---

## Step 2 — Deploy to Railway

1. Go to https://railway.app and sign up (free)
2. Click **New Project → Deploy from GitHub repo**
3. Select your `netguard-license` repo
4. Railway auto-detects Python and deploys

### Set environment variables in Railway dashboard:

| Variable | Value |
|----------|-------|
| `ADMIN_SECRET` | A long random string — YOUR password to the admin panel |
| `SIGNING_KEY` | Another long random string — used to sign license tokens |
| `DB_PATH` | `/data/licenses.db` |

Generate secure values:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```
Run twice — one for ADMIN_SECRET, one for SIGNING_KEY.

### Add persistent storage (Railway Volume):
In Railway dashboard → your service → **Volumes** → Add Volume → Mount path: `/data`

This ensures the database survives redeploys.

---

## Step 3 — Get your URL

Railway gives you a URL like:
```
https://netguard-license-production.railway.app
```

Test it:
```bash
curl https://netguard-license-production.railway.app/health
# → {"status":"ok","service":"NetGuard License Server"}
```

---

## Step 4 — Access admin dashboard

Open in browser:
```
https://netguard-license-production.railway.app/admin
```

Enter your `ADMIN_SECRET` to log in.

---

## Step 5 — Create your first license

In the admin dashboard:
1. Click **New License**
2. Enter client name + email
3. Choose tier: **Subscription** (annual) or **Perpetual**
4. Click **Generate License**
5. Copy the key (format: `NG-XXXX-XXXX-XXXX-XXXX`)
6. Send it to your client

---

## Step 6 — Wire into NetGuard backend

Copy `license_client.py` into your `netguard-complete/backend/` folder.

In `server.py`, add at the top:
```python
from license_client import validate_license, activate_license, get_mode, get_machine_id

# Run on startup
license_state = validate_license()
print(f"License mode: {license_state['mode']}")
```

Add these API endpoints to `server.py`:
```python
@app.get("/api/license/status")
def license_status():
    from license_client import _license_state, get_machine_id
    return {**_license_state, "machine_id": get_machine_id()}

@app.post("/api/license/activate")
def license_activate(data: dict):
    from license_client import activate_license
    return activate_license(data["key"])
```

Set the environment variable pointing to your Railway URL:
```bash
export LICENSE_SERVER="https://netguard-license-production.railway.app"
```

Or add it to your `run.sh`:
```bash
export LICENSE_SERVER="https://netguard-license-production.railway.app"
```

---

## How licensing works end-to-end

```
Client installs NetGuard
        ↓
NetGuard starts → calls /licenses/validate
        ↓
License server checks: key valid? machine registered? not expired?
        ↓
Returns "full" or "demo"
        ↓
NetGuard unlocks/locks modules accordingly
```

**Offline grace period:**
If the license server is unreachable, NetGuard uses the cached result
for 3 days before falling back to demo mode.

---

## Client activation flow

1. You generate license key in admin dashboard
2. You email key to client
3. Client opens NetGuard → License page → pastes key
4. NetGuard calls `/licenses/activate` → registers their machine
5. From that point, `/licenses/validate` works on every startup

---

## License tiers

| Tier | Behavior |
|------|----------|
| **Subscription** | Has expiry date. Stops working after expiry. You extend or renew. |
| **Perpetual** | No expiry. Works forever. Higher one-time price. |

**Demo mode** (no/expired/revoked license):
- Discovery, Audit, IDS work
- Advanced modules locked
- PDF reports watermarked

**Full mode** (valid license):
- All 12 modules unlocked
- No watermarks
- All exports enabled

---

## Revoking a license

In admin dashboard → find license → click **Revoke**.
Takes effect immediately on next NetGuard startup (or within grace period).

---

## Cost

Railway free tier: 500 compute hours/month — enough for licensing server.
If you exceed: $5/month hobby plan.

That's it. The entire licensing infrastructure costs less than a coffee per month.
