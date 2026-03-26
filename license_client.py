"""
NetGuard License Client
Drop this file into your NetGuard backend folder.
It validates the license against the cloud server on startup,
with a 3-day offline grace period.
"""

import json, os, time, hashlib, hmac, requests
from datetime import datetime, timedelta
from pathlib import Path

# ── CONFIG ────────────────────────────────────────────────────
LICENSE_SERVER   = os.environ.get("LICENSE_SERVER", "https://your-app.railway.app")
SIGNING_KEY      = os.environ.get("SIGNING_KEY", "netguard-signing-key-change-me")
GRACE_PERIOD_DAYS = 3
CACHE_FILE       = Path.home() / "Library" / "Application Support" / "NetGuard" / ".license_cache"

# ── STATE ─────────────────────────────────────────────────────
_license_state = {
    "mode":        "demo",   # "demo" | "full"
    "client_name": None,
    "tier":        None,
    "expires_at":  None,
    "reason":      "Not validated yet",
    "last_check":  None,
}

# ── HELPERS ───────────────────────────────────────────────────
def _read_cached() -> dict | None:
    try:
        if CACHE_FILE.exists():
            data = json.loads(CACHE_FILE.read_text())
            cached_at = datetime.fromisoformat(data.get("cached_at", "2000-01-01"))
            if datetime.utcnow() - cached_at < timedelta(days=GRACE_PERIOD_DAYS):
                return data
    except Exception:
        pass
    return None

def _write_cache(data: dict):
    try:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        data["cached_at"] = datetime.utcnow().isoformat()
        CACHE_FILE.write_text(json.dumps(data))
    except Exception:
        pass

def _read_license_file() -> tuple[str, str] | None:
    """Find .nglic file and extract key + machine_id"""
    search_paths = [
        Path.home() / "Library" / "Application Support" / "NetGuard",
        Path("/Applications/NetGuard.app/Contents/Resources"),
        Path.home() / "Downloads" / "netguard-complete",
        Path(__file__).parent.parent,
        Path.cwd(),
    ]
    for p in search_paths:
        for f in (p.glob("*.nglic") if p.exists() else []):
            try:
                content = f.read_text()
                key = None
                for line in content.splitlines():
                    if line.startswith("KEY:"):
                        key = line.split(":", 1)[1].strip()
                if key:
                    return key, _get_machine_id()
            except Exception:
                continue
    return None

def _get_machine_id() -> str:
    """Generate deterministic machine ID from hardware info"""
    import platform, uuid
    raw = "|".join([
        platform.node(),
        platform.machine(),
        str(uuid.getnode()),
        platform.system(),
    ])
    return "NG-" + hashlib.sha256(raw.encode()).hexdigest()[:16].upper()

# ── MAIN VALIDATION ───────────────────────────────────────────
def validate_license() -> dict:
    """
    Called on NetGuard startup.
    Returns the license state dict.
    Sets global _license_state.
    """
    global _license_state

    creds = _read_license_file()
    if not creds:
        _license_state = {"mode": "demo", "reason": "No license file found"}
        return _license_state

    key, machine_id = creds

    # Try online validation
    try:
        resp = requests.post(
            f"{LICENSE_SERVER}/licenses/validate",
            json={"license_key": key, "machine_id": machine_id},
            timeout=5
        )
        data = resp.json()

        if data.get("valid"):
            _license_state = {
                "mode":        "full",
                "client_name": data.get("client_name"),
                "tier":        data.get("tier"),
                "expires_at":  data.get("expires_at"),
                "reason":      "OK",
                "last_check":  datetime.utcnow().isoformat(),
            }
            _write_cache(_license_state)
        else:
            _license_state = {
                "mode":   "demo",
                "reason": data.get("reason", "Invalid license"),
            }

    except requests.exceptions.RequestException:
        # Server unreachable — try grace period cache
        cached = _read_cached()
        if cached and cached.get("mode") == "full":
            _license_state = {**cached, "reason": f"Offline (grace period — last validated {cached.get('cached_at','?')[:10]})"}
        else:
            _license_state = {"mode": "demo", "reason": "License server unreachable and no valid cache"}

    return _license_state

def activate_license(key: str) -> dict:
    """
    Called when user drops .nglic file into the app.
    Registers this machine with the license server.
    """
    machine_id = _get_machine_id()
    try:
        resp = requests.post(
            f"{LICENSE_SERVER}/licenses/activate",
            json={
                "license_key":  key,
                "machine_id":   machine_id,
                "machine_info": _get_machine_info(),
            },
            timeout=10
        )
        if resp.status_code == 200:
            data = resp.json()
            state = {
                "mode":        "full",
                "client_name": data.get("client_name"),
                "tier":        data.get("tier"),
                "expires_at":  data.get("expires_at"),
                "reason":      "Activated",
                "last_check":  datetime.utcnow().isoformat(),
            }
            _write_cache(state)
            return {"success": True, **state}
        else:
            err = resp.json().get("detail", "Activation failed")
            return {"success": False, "reason": err}
    except requests.exceptions.RequestException as e:
        return {"success": False, "reason": f"Cannot reach license server: {e}"}

def get_mode() -> str:
    """Quick check — returns 'full' or 'demo'"""
    return _license_state.get("mode", "demo")

def get_machine_id() -> str:
    return _get_machine_id()

def _get_machine_info() -> dict:
    import platform
    return {
        "os":       platform.system(),
        "os_ver":   platform.version()[:50],
        "hostname": platform.node(),
        "arch":     platform.machine(),
    }
