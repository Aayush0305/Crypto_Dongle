"""
secure_bindings.py
------------------
Manages local persistent configuration binding desktop applications and
web portals to authorized STM32 Hardware Security Dongle users.
"""

import os
import json
import threading
from datetime import datetime

BINDINGS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure_bindings.json")
_lock = threading.Lock()


def load_bindings() -> dict:
    """Load all app bindings from JSON file."""
    with _lock:
        if not os.path.exists(BINDINGS_FILE):
            return {}
        try:
            with open(BINDINGS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}


def save_bindings(data: dict):
    """Save all app bindings to JSON file."""
    with _lock:
        try:
            with open(BINDINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            print(f"[BINDINGS] Failed to save bindings: {e}")


def bind_app(app_id: str, username: str, user_id: int = 0, meta: dict = None) -> bool:
    """
    Bind an application or portal (e.g. 'notepad', 'iitb_portal') to a specific dongle user.
    """
    bindings = load_bindings()
    entry = {
        "app_id": app_id,
        "bound_username": username.strip(),
        "bound_user_id": user_id,
        "bound_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": "ACTIVE",
        "meta": meta or {}
    }
    bindings[app_id] = entry
    save_bindings(bindings)
    return True


def unbind_app(app_id: str) -> bool:
    """Remove binding for a given application or portal."""
    bindings = load_bindings()
    if app_id in bindings:
        del bindings[app_id]
        save_bindings(bindings)
        return True
    return False


def get_binding(app_id: str) -> dict:
    """Return binding info dict for an application or None."""
    bindings = load_bindings()
    return bindings.get(app_id)


def is_bound(app_id: str) -> bool:
    """Check whether an application or portal is currently bound."""
    b = get_binding(app_id)
    return b is not None and b.get("status") == "ACTIVE"
