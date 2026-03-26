"""
NetGuard License Server
Deploys to Railway.app in 2 minutes
"""

from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional
import sqlite3, hashlib, hmac, secrets, json, os
from datetime import datetime, timedelta
import uuid

app = FastAPI(title="NetGuard License Server", version="1.0.0", docs_url=None, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── CONFIG ──────────────────────────────────────────────────────
ADMIN_SECRET      = os.environ.get("ADMIN_SECRET", "change-me-before-deploying")
SIGNING_KEY       = os.environ.get("SIGNING_KEY",  "netguard-signing-key-change-me")
DB_PATH           = os.environ.get("DB_PATH",       "/data/licenses.db")
GRACE_PERIOD_DAYS = int(os.environ.get("GRACE_PERIOD_DAYS", "3"))

# ── DATABASE ─────────────────────────────────────────────────────
def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS licenses (
            id            TEXT PRIMARY KEY,
            key           TEXT UNIQUE NOT NULL,
            client_name   TEXT NOT NULL,
            client_email  TEXT NOT NULL,
            tier          TEXT NOT NULL DEFAULT 'subscription',
            status        TEXT NOT NULL DEFAULT 'active',
            max_machines  INTEGER DEFAULT 1,
            created_at    TEXT NOT NULL,
            expires_at    TEXT,
            activated_at  TEXT,
            last_seen     TEXT,
            notes         TEXT
        );
        CREATE TABLE IF NOT EXISTS activations (
            id            TEXT PRIMARY KEY,
            license_id    TEXT NOT NULL,
            machine_id    TEXT NOT NULL,
            machine_info  TEXT,
            activated_at  TEXT NOT NULL,
            last_seen     TEXT,
            ip_address    TEXT,
            FOREIGN KEY (license_id) REFERENCES licenses(id)
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id            TEXT PRIMARY KEY,
            license_id    TEXT,
            action        TEXT NOT NULL,
            detail        TEXT,
            ip_address    TEXT,
            timestamp     TEXT NOT NULL
        );
    """)
    conn.commit()
    conn.close()

init_db()

# ── HELPERS ──────────────────────────────────────────────────────
def generate_key():
    parts = [secrets.token_hex(2).upper() for _ in range(4)]
    return "NG-" + "-".join(parts)

def sign(data: dict) -> str:
    payload = json.dumps({k: v for k, v in data.items() if k != "signature"}, sort_keys=True)
    return hmac.new(SIGNING_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()

def log(conn, license_id, action, detail, ip=""):
    conn.execute(
        "INSERT INTO audit_log VALUES (?,?,?,?,?,?)",
        (str(uuid.uuid4()), license_id, action, detail, ip, datetime.utcnow().isoformat())
    )

def check_valid(lic: dict):
    if lic["status"] == "revoked":    return False, "License revoked"
    if lic["status"] == "suspended":  return False, "License suspended"
    if lic["expires_at"]:
        if datetime.utcnow() > datetime.fromisoformat(lic["expires_at"]):
            return False, f"License expired on {lic['expires_at'][:10]}"
    return True, "OK"

# ── AUTH ─────────────────────────────────────────────────────────
security = HTTPBearer()
def admin(creds: HTTPAuthorizationCredentials = Depends(security)):
    if creds.credentials != ADMIN_SECRET:
        raise HTTPException(401, "Invalid admin secret")

# ── MODELS ───────────────────────────────────────────────────────
class CreateLicense(BaseModel):
    client_name:   str
    client_email:  str
    tier:          str = "subscription"   # subscription | perpetual
    duration_days: Optional[int] = 365    # ignored if perpetual
    max_machines:  int = 1
    notes:         Optional[str] = None

class ActivateReq(BaseModel):
    license_key:  str
    machine_id:   str
    machine_info: Optional[dict] = None

class ValidateReq(BaseModel):
    license_key: str
    machine_id:  str

# ── ADMIN: CREATE ─────────────────────────────────────────────────
@app.post("/admin/licenses", dependencies=[Depends(admin)])
def create_license(req: CreateLicense, request: Request):
    conn = get_db()
    lid  = str(uuid.uuid4())
    key  = generate_key()
    now  = datetime.utcnow().isoformat()
    exp  = None if req.tier == "perpetual" else (datetime.utcnow() + timedelta(days=req.duration_days)).isoformat()

    conn.execute(
        "INSERT INTO licenses VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (lid, key, req.client_name, req.client_email,
         req.tier, "active", req.max_machines, now, exp, None, None, req.notes)
    )
    log(conn, lid, "created", f"{req.client_name} | {req.tier} | exp:{exp}", request.client.host)
    conn.commit(); conn.close()

    return {"id": lid, "key": key, "client_name": req.client_name,
            "tier": req.tier, "expires_at": exp, "max_machines": req.max_machines}

# ── ADMIN: LIST ───────────────────────────────────────────────────
@app.get("/admin/licenses", dependencies=[Depends(admin)])
def list_licenses(status: Optional[str] = None):
    conn = get_db()
    q = "SELECT * FROM licenses" + (" WHERE status=?" if status else "") + " ORDER BY created_at DESC"
    rows = conn.execute(q, (status,) if status else ()).fetchall()
    conn.close()
    return [dict(r) for r in rows]

# ── ADMIN: GET ONE ────────────────────────────────────────────────
@app.get("/admin/licenses/{lid}", dependencies=[Depends(admin)])
def get_license(lid: str):
    conn = get_db()
    lic  = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    if not lic: raise HTTPException(404, "Not found")
    acts = conn.execute("SELECT * FROM activations WHERE license_id=? ORDER BY activated_at DESC", (lid,)).fetchall()
    logs = conn.execute("SELECT * FROM audit_log WHERE license_id=? ORDER BY timestamp DESC LIMIT 50", (lid,)).fetchall()
    conn.close()
    return {"license": dict(lic), "activations": [dict(a) for a in acts], "audit": [dict(l) for l in logs]}

# ── ADMIN: REVOKE ─────────────────────────────────────────────────
@app.post("/admin/licenses/{lid}/revoke", dependencies=[Depends(admin)])
def revoke(lid: str, request: Request, reason: str = "Admin revoked"):
    conn = get_db()
    if not conn.execute("SELECT id FROM licenses WHERE id=?", (lid,)).fetchone():
        raise HTTPException(404, "Not found")
    conn.execute("UPDATE licenses SET status='revoked' WHERE id=?", (lid,))
    log(conn, lid, "revoked", reason, request.client.host)
    conn.commit(); conn.close()
    return {"status": "revoked"}

# ── ADMIN: EXTEND ─────────────────────────────────────────────────
@app.post("/admin/licenses/{lid}/extend", dependencies=[Depends(admin)])
def extend(lid: str, days: int, request: Request):
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE id=?", (lid,)).fetchone()
    if not lic: raise HTTPException(404, "Not found")
    lic = dict(lic)
    base = datetime.fromisoformat(lic["expires_at"]) if lic["expires_at"] else datetime.utcnow()
    new_exp = (base + timedelta(days=days)).isoformat()
    conn.execute("UPDATE licenses SET expires_at=?, status='active' WHERE id=?", (new_exp, lid))
    log(conn, lid, "extended", f"+{days} days → {new_exp[:10]}", request.client.host)
    conn.commit(); conn.close()
    return {"new_expiry": new_exp}

# ── ADMIN: STATS ──────────────────────────────────────────────────
@app.get("/admin/stats", dependencies=[Depends(admin)])
def stats():
    conn = get_db()
    def count(q, *a): return conn.execute(q, a).fetchone()[0]
    result = {
        "total":        count("SELECT COUNT(*) FROM licenses"),
        "active":       count("SELECT COUNT(*) FROM licenses WHERE status='active'"),
        "revoked":      count("SELECT COUNT(*) FROM licenses WHERE status='revoked'"),
        "perpetual":    count("SELECT COUNT(*) FROM licenses WHERE tier='perpetual'"),
        "subscription": count("SELECT COUNT(*) FROM licenses WHERE tier='subscription'"),
        "activations":  count("SELECT COUNT(*) FROM activations"),
        "expiring_30d": count("SELECT COUNT(*) FROM licenses WHERE status='active' AND expires_at IS NOT NULL AND expires_at<?",
                              (datetime.utcnow() + timedelta(days=30)).isoformat()),
        "recent_logs":  [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 20").fetchall()],
    }
    conn.close()
    return result

# ── CLIENT: ACTIVATE ──────────────────────────────────────────────
@app.post("/licenses/activate")
def activate(req: ActivateReq, request: Request):
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE key=?", (req.license_key,)).fetchone()
    if not lic:
        conn.close(); raise HTTPException(404, "License key not found")
    lic = dict(lic)
    valid, reason = check_valid(lic)
    if not valid:
        conn.close(); raise HTTPException(403, reason)

    acts = conn.execute("SELECT * FROM activations WHERE license_id=?", (lic["id"],)).fetchall()
    machine_registered = any(a["machine_id"] == req.machine_id for a in acts)

    if not machine_registered:
        if len(acts) >= lic["max_machines"]:
            conn.close()
            raise HTTPException(403, f"Machine limit reached ({lic['max_machines']}). Contact KV Security Tools to add machines.")
        conn.execute(
            "INSERT INTO activations VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), lic["id"], req.machine_id,
             json.dumps(req.machine_info or {}),
             datetime.utcnow().isoformat(), datetime.utcnow().isoformat(),
             request.client.host)
        )
        log(conn, lic["id"], "activated", f"Machine: {req.machine_id}", request.client.host)

    now = datetime.utcnow().isoformat()
    conn.execute("UPDATE licenses SET last_seen=?, activated_at=COALESCE(activated_at,?) WHERE id=?",
                 (now, now, lic["id"]))
    conn.execute("UPDATE activations SET last_seen=? WHERE license_id=? AND machine_id=?",
                 (now, lic["id"], req.machine_id))
    conn.commit(); conn.close()

    token = {
        "license_id":  lic["id"],
        "machine_id":  req.machine_id,
        "client_name": lic["client_name"],
        "tier":        lic["tier"],
        "expires_at":  lic["expires_at"],
        "issued_at":   now,
    }
    token["signature"] = sign(token)

    return {
        "status":      "activated",
        "client_name": lic["client_name"],
        "tier":        lic["tier"],
        "expires_at":  lic["expires_at"],
        "token":       token,
    }

# ── CLIENT: VALIDATE ─────────────────────────────────────────────
@app.post("/licenses/validate")
def validate(req: ValidateReq, request: Request):
    conn = get_db()
    lic = conn.execute("SELECT * FROM licenses WHERE key=?", (req.license_key,)).fetchone()
    if not lic:
        conn.close()
        return {"valid": False, "reason": "License not found", "mode": "demo"}

    lic  = dict(lic)
    valid, reason = check_valid(lic)
    now  = datetime.utcnow().isoformat()

    conn.execute("UPDATE licenses SET last_seen=? WHERE id=?", (now, lic["id"]))
    conn.execute("UPDATE activations SET last_seen=? WHERE license_id=? AND machine_id=?",
                 (now, lic["id"], req.machine_id))
    conn.commit()

    if not valid:
        conn.close()
        return {"valid": False, "reason": reason, "mode": "demo"}

    act = conn.execute(
        "SELECT * FROM activations WHERE license_id=? AND machine_id=?",
        (lic["id"], req.machine_id)
    ).fetchone()
    conn.close()

    if not act:
        return {"valid": False, "reason": "Machine not activated for this license", "mode": "demo"}

    return {
        "valid":       True,
        "mode":        "full",
        "client_name": lic["client_name"],
        "tier":        lic["tier"],
        "expires_at":  lic["expires_at"],
        "reason":      "OK",
    }

# ── HEALTH ───────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok", "service": "NetGuard License Server", "version": "1.0.0"}

# ── ADMIN DASHBOARD (served from same server) ─────────────────────
@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard():
    with open(os.path.join(os.path.dirname(__file__), "admin.html")) as f:
        return f.read()
