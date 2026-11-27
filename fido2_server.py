"""
fido2_server.py
---------------
Local FIDO2 WebAuthn Authentication Server for STM32H753 PIV & FIDO2 Security Dongle.

Provides:
- Standalone HTTP server or embedded background thread (default: http://localhost:5000).
- REST API for WebAuthn registration and authentication:
    POST /api/register/options
    POST /api/register/verify
    POST /api/authenticate/options
    POST /api/authenticate/verify  -> returns 32-byte 2FA token
    GET  /api/status
    GET  /api/credentials
    POST /api/token/verify
    POST /api/credentials/delete
- Modern, responsive HTML5 WebAuthn Demo Web Portal served at GET /
- Persistent storage of registered credentials in 'fido2_credentials.json'.
"""

import os
import sys
import json
import time
import base64
import enum
import secrets
import threading
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

from fido2.server import Fido2Server
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialType,
    UserVerificationRequirement,
    RegistrationResponse,
    AuthenticationResponse,
    AttestedCredentialData
)

DEFAULT_PORT = 5000
DEFAULT_RP_ID = "localhost"
DEFAULT_RP_NAME = "STM32 PIV & FIDO2 Security Dongle"
CREDENTIALS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fido2_credentials.json")


class WebAuthnJSONEncoder(json.JSONEncoder):
    """Encodes bytes as base64url and Enums as their values for WebAuthn JSON payloads."""
    def default(self, obj):
        if isinstance(obj, enum.Enum):
            return obj.value
        if isinstance(obj, bytes):
            return base64.urlsafe_b64encode(obj).rstrip(b'=').decode('ascii')
        return super().default(obj)


class Fido2Store:
    """Manages persistent credentials and active 2FA session states."""
    def __init__(self, filepath=CREDENTIALS_FILE):
        self.filepath = filepath
        self.lock = threading.RLock()
        self.credentials = {}      # username -> list of cred_dicts
        self.registration_states = {}  # session_id or username -> (state, expire_ts)
        self.auth_states = {}          # session_id or username -> (state, expire_ts)
        self.active_tokens = {}        # token_hex -> { "username": ..., "created_at": ..., "expires_at": ... }
        self.logs = []                 # list of log string entries
        self.load()

    def log(self, message: str):
        ts = datetime.now().strftime("%H:%M:%S")
        entry = f"[{ts}] {message}"
        print(entry)
        with self.lock:
            self.logs.append(entry)
            if len(self.logs) > 200:
                self.logs.pop(0)

    def load(self):
        with self.lock:
            if os.path.exists(self.filepath):
                try:
                    with open(self.filepath, 'r', encoding='utf-8') as f:
                        self.credentials = json.load(f)
                except Exception as e:
                    print(f"[STORE] Failed to load credentials from {self.filepath}: {e}")
                    self.credentials = {}
            else:
                self.credentials = {}

    def save(self):
        with self.lock:
            try:
                with open(self.filepath, 'w', encoding='utf-8') as f:
                    json.dump(self.credentials, f, indent=2)
            except Exception as e:
                print(f"[STORE] Failed to save credentials to {self.filepath}: {e}")

    def add_credential(self, username: str, cred_data_hex: str, cred_id_hex: str, display_name: str = ""):
        with self.lock:
            if username not in self.credentials:
                self.credentials[username] = []
            
            # Remove any existing credential with same ID
            self.credentials[username] = [c for c in self.credentials[username] if c.get("cred_id") != cred_id_hex]
            
            entry = {
                "username": username,
                "display_name": display_name or username,
                "cred_id": cred_id_hex,
                "cred_data": cred_data_hex,
                "sign_count": 0,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            self.credentials[username].append(entry)
        self.save()
        self.log(f"Credential registered for user '{username}' (ID: {cred_id_hex[:16]}...)")

    def delete_user_credentials(self, username: str):
        with self.lock:
            matched = [u for u in self.credentials if u.lower() == username.lower()]
            for u in matched:
                del self.credentials[u]
        self.save()
        self.log(f"All FIDO2 credentials deleted for user '{username}'")

    def get_user_credentials(self, username: str):
        with self.lock:
            entries = self.credentials.get(username, [])
            if not entries:
                for u, c in self.credentials.items():
                    if u.lower() == username.lower():
                        entries = c
                        break

        # If not found in local cache, query hardware dongle directly
        if not entries:
            try:
                sync_credentials_from_dongle()
                with self.lock:
                    entries = self.credentials.get(username, [])
                    if not entries:
                        for u, c in self.credentials.items():
                            if u.lower() == username.lower():
                                entries = c
                                break
            except Exception:
                pass

        results = []
        for e in entries:
            try:
                raw_bytes = bytes.fromhex(e["cred_data"])
                cred = AttestedCredentialData(raw_bytes)
                results.append((cred, e))
            except Exception as ex:
                self.log(f"Error decoding credential for {username}: {ex}")
        return results

    def get_all_credentials(self):
        with self.lock:
            all_list = []
            for user, creds in self.credentials.items():
                for c in creds:
                    all_list.append({
                        "username": user,
                        "display_name": c.get("display_name", user),
                        "cred_id": c.get("cred_id", ""),
                        "sign_count": c.get("sign_count", 0),
                        "created_at": c.get("created_at", "")
                    })
            return all_list

    def delete_credential(self, username: str, cred_id: str = None):
        deleted = False
        with self.lock:
            if username in self.credentials:
                if cred_id:
                    self.credentials[username] = [c for c in self.credentials[username] if c.get("cred_id") != cred_id]
                else:
                    del self.credentials[username]
                deleted = True
        if deleted:
            self.save()
            self.log(f"Deleted credential for '{username}' (cred_id: {cred_id or 'all'})")
            return True
        return False

    def update_sign_count(self, username: str, cred_id_hex: str, new_count: int):
        with self.lock:
            if username in self.credentials:
                for c in self.credentials[username]:
                    if c.get("cred_id") == cred_id_hex:
                        c["sign_count"] = new_count
                        break
        self.save()

    def create_token(self, username: str, duration_sec: int = 600) -> str:
        """Create a cryptographically random 32-byte session token for 2FA."""
        token_bytes = secrets.token_bytes(32)
        token_hex = token_bytes.hex()
        now = time.time()
        with self.lock:
            self.active_tokens[token_hex] = {
                "username": username,
                "created_at": now,
                "expires_at": now + duration_sec
            }
        self.log(f"Issued 2FA Completion Token for '{username}': {token_hex[:16]}... (valid {duration_sec}s)")
        return token_hex

    def verify_token(self, token_hex: str) -> tuple[bool, str]:
        with self.lock:
            # Clean expired
            now = time.time()
            expired = [t for t, data in self.active_tokens.items() if data["expires_at"] < now]
            for t in expired:
                del self.active_tokens[t]

            if token_hex in self.active_tokens:
                data = self.active_tokens[token_hex]
                return True, data["username"]
        return False, ""


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Fido2RequestHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler implementing CORS, WebAuthn endpoints, and Web Portal UI."""
    store: Fido2Store = None
    server_fido: Fido2Server = None

    def log_message(self, format, *args):
        # Suppress noisy standard HTTP access logs; custom logging is handled via Fido2Store
        pass

    def _send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _send_json(self, status_code: int, data: dict):
        body = json.dumps(data, cls=WebAuthnJSONEncoder).encode('utf-8')
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status_code: int, html_str: str):
        body = html_str.encode('utf-8')
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        url_path = self.path.split('?')[0]

        if url_path == "/" or url_path == "/index.html":
            self._send_html(200, HTML_DASHBOARD)
            return

        if url_path == "/api/status":
            self._send_json(200, {
                "status": "online",
                "server": "STM32 PIV & FIDO2 WebAuthn Server",
                "rp_id": DEFAULT_RP_ID,
                "rp_name": DEFAULT_RP_NAME,
                "registered_users": len(self.store.credentials),
                "total_credentials": len(self.store.get_all_credentials())
            })
            return

        if url_path == "/api/credentials" or url_path == "/api/users":
            creds = self.store.get_all_credentials()
            self._send_json(200, {"status": "ok", "credentials": creds})
            return

        if url_path == "/api/logs":
            with self.store.lock:
                logs_copy = list(self.store.logs)
            self._send_json(200, {"status": "ok", "logs": logs_copy})
            return

        if url_path == "/api/sync":
            count = sync_credentials_from_dongle()
            self._send_json(200, {"status": "ok", "synced_count": count})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        url_path = self.path.split('?')[0]
        try:
            content_length = int(self.headers.get('Content-Length', 0))
            post_body = self.rfile.read(content_length)
            data = json.loads(post_body.decode('utf-8')) if post_body else {}
        except Exception as e:
            self._send_json(400, {"error": f"Invalid JSON payload: {e}"})
            return

        # ----------------------------------------------------------------------
        # 1. Registration Options
        # ----------------------------------------------------------------------
        if url_path == "/api/register/options":
            username = data.get("username", "").strip()
            display_name = data.get("displayName", username).strip() or username
            if not username:
                self._send_json(400, {"error": "Username is required"})
                return

            user_entity = PublicKeyCredentialUserEntity(
                id=username.encode('utf-8'),
                name=username,
                display_name=display_name
            )

            # Check existing credentials to exclude
            existing = self.store.get_user_credentials(username)
            exclude_list = [
                PublicKeyCredentialDescriptor(
                    type=PublicKeyCredentialType.PUBLIC_KEY,
                    id=cred.credential_id
                ) for cred, _ in existing
            ] if existing else None

            options, state = self.server_fido.register_begin(
                user=user_entity,
                credentials=exclude_list,
                user_verification=UserVerificationRequirement.DISCOURAGED
            )

            with self.store.lock:
                self.store.registration_states[username] = (state, time.time() + 300)

            self.store.log(f"Issued registration challenge for user '{username}'")
            self._send_json(200, dict(options))
            return

        # ----------------------------------------------------------------------
        # 2. Registration Verify
        # ----------------------------------------------------------------------
        if url_path == "/api/register/verify":
            username = data.get("username", "").strip()
            cred_resp_dict = data.get("credential") or data.get("response") or data
            if not username:
                self._send_json(400, {"error": "Username is required"})
                return

            with self.store.lock:
                state_data = self.store.registration_states.pop(username, None)

            if not state_data or state_data[1] < time.time():
                self._send_json(400, {"error": "Registration session expired or not found. Please restart registration."})
                return

            state = state_data[0]
            try:
                # Parse response from browser or python client
                reg_response = RegistrationResponse.from_dict(cred_resp_dict)
                auth_data = self.server_fido.register_complete(state, reg_response)
                cred_data = auth_data.credential_data
                cred_id_hex = cred_data.credential_id.hex()
                cred_raw_hex = bytes(cred_data).hex()

                display_name = data.get("displayName", username)
                self.store.add_credential(username, cred_raw_hex, cred_id_hex, display_name)

                self._send_json(200, {
                    "status": "ok",
                    "message": "FIDO2 Security Key registered successfully!",
                    "username": username,
                    "credential_id": cred_id_hex
                })
                return
            except Exception as e:
                self.store.log(f"Registration verification failed for '{username}': {e}")
                self._send_json(400, {"error": f"Registration verification failed: {e}"})
                return

        # ----------------------------------------------------------------------
        # 3. Authentication Options
        # ----------------------------------------------------------------------
        if url_path == "/api/authenticate/options":
            username = data.get("username", "").strip()
            allow_credentials = None

            if username:
                user_creds = self.store.get_user_credentials(username)
                if not user_creds:
                    self._send_json(404, {"error": f"No registered FIDO2 credentials found for user '{username}'."})
                    return
                allow_credentials = [
                    PublicKeyCredentialDescriptor(
                        type=PublicKeyCredentialType.PUBLIC_KEY,
                        id=c.credential_id
                    ) for c, _ in user_creds
                ]

            options, state = self.server_fido.authenticate_begin(
                credentials=allow_credentials,
                user_verification=UserVerificationRequirement.DISCOURAGED
            )

            session_id = secrets.token_hex(16)
            with self.store.lock:
                self.store.auth_states[session_id] = (state, username, time.time() + 300)

            resp_dict = dict(options)
            resp_dict["sessionId"] = session_id

            self.store.log(f"Issued authentication challenge for '{username or 'any registered user'}' (Session: {session_id[:8]}...)")
            self._send_json(200, resp_dict)
            return

        # ----------------------------------------------------------------------
        # 4. Authentication Verify (Issues 2FA Token!)
        # ----------------------------------------------------------------------
        if url_path == "/api/authenticate/verify":
            session_id = data.get("sessionId", "")
            username = data.get("username", "").strip()
            auth_resp_dict = data.get("assertion") or data.get("response") or data

            state = None
            target_user = username

            with self.store.lock:
                if session_id and session_id in self.store.auth_states:
                    state_entry = self.store.auth_states.pop(session_id)
                    if state_entry[2] >= time.time():
                        state = state_entry[0]
                        if not target_user:
                            target_user = state_entry[1]

            if not state:
                # Try finding matching state if session_id wasn't passed
                self._send_json(400, {"error": "Authentication session expired or invalid. Please retry."})
                return

            try:
                auth_response = AuthenticationResponse.from_dict(auth_resp_dict)

                # Find candidate credentials to verify against
                candidate_creds = []
                cred_map = {}
                if target_user:
                    for c, raw in self.store.get_user_credentials(target_user):
                        candidate_creds.append(c)
                        cred_map[c.credential_id] = (target_user, raw)
                else:
                    for u in list(self.store.credentials.keys()):
                        for c, raw in self.store.get_user_credentials(u):
                            candidate_creds.append(c)
                            cred_map[c.credential_id] = (u, raw)

                if not candidate_creds:
                    self._send_json(400, {"error": "No matching credentials registered on server."})
                    return

                verified_cred = self.server_fido.authenticate_complete(state, candidate_creds, auth_response)
                verified_id = verified_cred.credential_id
                resolved_user, cred_entry = cred_map.get(verified_id, (target_user, {}))

                # Update sign count
                new_counter = auth_response.response.authenticator_data.counter
                self.store.update_sign_count(resolved_user, verified_id.hex(), new_counter)

                # Generate 32-byte 2FA Token
                token_hex = self.store.create_token(resolved_user, duration_sec=600)

                self.store.log(f"Authentication SUCCESS for user '{resolved_user}'! Sign Counter: {new_counter}")
                self._send_json(200, {
                    "status": "ok",
                    "message": "FIDO2 Authentication Successful! 2FA Token Granted.",
                    "username": resolved_user,
                    "credential_id": verified_id.hex(),
                    "token": token_hex,
                    "sign_count": new_counter
                })
                return
            except Exception as e:
                self.store.log(f"Authentication verification failed: {e}")
                self._send_json(400, {"error": f"Authentication verification failed: {e}"})
                return

        # ----------------------------------------------------------------------
        # 5. Token Verify
        # ----------------------------------------------------------------------
        if url_path == "/api/token/verify":
            token_hex = data.get("token", "").strip()
            valid, user = self.store.verify_token(token_hex)
            self._send_json(200, {
                "status": "ok",
                "valid": valid,
                "username": user
            })
            return

        # ----------------------------------------------------------------------
        # 6. Delete Credential
        # ----------------------------------------------------------------------
        if url_path == "/api/credentials/delete":
            username = data.get("username", "").strip()
            cred_id = data.get("cred_id", "").strip() or None
            if not username:
                self._send_json(400, {"error": "Username is required"})
                return
            ok = self.store.delete_credential(username, cred_id)
            self._send_json(200, {"status": "ok" if ok else "not_found"})
            return

        self._send_json(404, {"error": "Endpoint not found"})


# ------------------------------------------------------------------------------
# Built-in Modern WebAuthn Portal (HTML / CSS / JS)
# ------------------------------------------------------------------------------
HTML_DASHBOARD = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>IIT Bombay — Hardware WebAuthn & FIDO2 Gateway</title>
  <style>
    :root {
      --bg: #10141a;
      --card-bg: #161d26;
      --card-border: #233040;
      --primary: #1976d2;
      --primary-hover: #1e88e5;
      --success: #2e7d32;
      --danger: #c62828;
      --iitb-navy: #002147;
      --iitb-gold: #c69214;
      --text: #ffffff;
      --text-dim: #9e9e9e;
      --font: 'Segoe UI', system-ui, -apple-system, sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: var(--font);
      padding: 24px;
      display: flex;
      justify-content: center;
      position: relative;
      min-height: 100vh;
      overflow-x: hidden;
    }
    body::before {
      content: 'IIT BOMBAY';
      position: fixed;
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%) rotate(-25deg);
      font-size: 50px;
      font-weight: 900;
      color: rgba(255, 255, 255, 0.035);
      white-space: nowrap;
      pointer-events: none;
      z-index: 0;
      letter-spacing: 6px;
    }
    .container {
      width: 100%;
      max-width: 960px;
      display: flex;
      flex-direction: column;
      gap: 20px;
      position: relative;
      z-index: 1;
    }
    header {
      background: linear-gradient(135deg, #002147 0%, #0b2545 60%, #134074 100%);
      padding: 22px 26px;
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      box-shadow: 0 4px 20px rgba(0,0,0,0.5);
      border-bottom: 4px solid var(--iitb-gold);
    }
    .brand-group {
      display: flex;
      align-items: center;
      gap: 16px;
    }
    .crest-icon {
      width: 50px;
      height: 50px;
      background: #002147;
      border: 2px solid var(--iitb-gold);
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 0 10px rgba(198, 146, 20, 0.3);
      flex-shrink: 0;
    }
    .header-title h1 { font-size: 20px; font-weight: 700; color: #ffffff; }
    .header-title p { font-size: 13px; color: #b0bec5; margin-top: 3px; }
    .status-badge {
      background: rgba(46, 125, 50, 0.9);
      padding: 6px 14px;
      border-radius: 20px;
      font-size: 12px;
      font-weight: bold;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid rgba(255,255,255,0.2);
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 20px;
    }
    @media (max-width: 768px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      padding: 20px;
      box-shadow: 0 2px 8px rgba(0,0,0,0.2);
    }
    .card h2 {
      font-size: 16px;
      margin-bottom: 14px;
      display: flex;
      align-items: center;
      gap: 8px;
      color: #64b5f6;
    }
    label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      color: var(--text-dim);
      margin-bottom: 6px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    input, select {
      width: 100%;
      background: #2a2a2a;
      border: 1px solid #3d3d3d;
      color: #fff;
      padding: 10px 12px;
      border-radius: 6px;
      font-size: 14px;
      margin-bottom: 14px;
      outline: none;
      transition: border 0.2s;
    }
    input:focus, select:focus { border-color: var(--primary); }
    button {
      width: 100%;
      background: var(--primary);
      color: white;
      border: none;
      padding: 12px;
      border-radius: 6px;
      font-size: 14px;
      font-weight: bold;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      transition: background 0.2s;
    }
    button:hover { background: var(--primary-hover); }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn-green { background: var(--success); }
    .btn-green:hover { background: #388e3c; }
    .alert-box {
      margin-top: 14px;
      padding: 12px;
      border-radius: 6px;
      font-size: 13px;
      word-break: break-all;
      display: none;
    }
    .alert-success { background: #1b5e20; border: 1px solid #2e7d32; display: block; }
    .alert-error { background: #b71c1c; border: 1px solid #d32f2f; display: block; }
    .token-display {
      background: #000;
      color: #00e676;
      font-family: monospace;
      padding: 10px;
      border-radius: 4px;
      font-size: 12px;
      margin-top: 8px;
      border: 1px dashed #2e7d32;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
      margin-top: 10px;
    }
    th, td {
      text-align: left;
      padding: 10px;
      border-bottom: 1px solid #2a2a2a;
    }
    th { color: var(--text-dim); font-size: 11px; text-transform: uppercase; }
    .btn-del {
      background: transparent;
      border: 1px solid #ef5350;
      color: #ef5350;
      padding: 4px 8px;
      border-radius: 4px;
      cursor: pointer;
      font-size: 11px;
      width: auto;
    }
    .btn-del:hover { background: #ef5350; color: #fff; }
    .log-terminal {
      background: #0a0a0a;
      color: #81c784;
      font-family: 'Consolas', monospace;
      font-size: 12px;
      height: 180px;
      overflow-y: auto;
      padding: 12px;
      border-radius: 6px;
      border: 1px solid #222;
      white-space: pre-wrap;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand-group">
        <svg class="crest-icon" viewBox="0 0 100 100">
          <circle cx="50" cy="50" r="46" fill="#002147" stroke="#c69214" stroke-width="4"/>
          <circle cx="50" cy="50" r="37" fill="none" stroke="#f39c12" stroke-width="1.5" stroke-dasharray="4,2"/>
          <path d="M 28 66 Q 50 61 72 66 L 72 71 Q 50 66 28 71 Z" fill="#ffffff"/>
          <path d="M 28 59 Q 50 54 72 59 L 72 64 Q 50 59 28 64 Z" fill="#ffffff"/>
          <circle cx="50" cy="42" r="10" fill="#f39c12"/>
          <path d="M 45 42 Q 50 28 55 42 Z" fill="#fff59d"/>
          <text x="50" y="85" text-anchor="middle" font-size="7.5" font-weight="900" fill="#f39c12" letter-spacing="1">IIT BOMBAY</text>
        </svg>
        <div class="header-title">
          <div style="font-size: 12px; color: #f39c12; font-weight: 700; letter-spacing: 0.5px;">भारतीय प्रौद्योगिकी संस्थान बॉम्बे | IIT BOMBAY</div>
          <h1 style="font-size: 20px; font-weight: 700; margin-top: 2px;">Hardware Cryptography Portal</h1>
          <p style="font-size: 13px; color: #b0bec5; margin-top: 2px;">Hardware Cryptographic WebAuthn & FIDO2 Security Gateway</p>
        </div>
      </div>
      <div class="status-badge" id="statusBadge">● FIDO2 Token Gateway Active</div>
    </header>

    <div class="grid">
      <!-- Registration Card -->
      <div class="card">
        <h2>🔑 Register FIDO2 Key</h2>
        <label>Client Username</label>
        <input type="text" id="regUsername" placeholder="e.g. alice" />
        <label>Display Name</label>
        <input type="text" id="regDisplay" placeholder="e.g. Alice Smith" />
        <button id="btnRegister" onclick="registerCredential()" class="btn-green">
          <span>Register Connected Security Key</span>
        </button>
        <div id="regAlert" class="alert-box"></div>
      </div>

      <!-- Authentication Card -->
      <div class="card">
        <h2>🔒 Authenticate & 2FA Token</h2>
        <label>Select User</label>
        <select id="authSelectUser">
          <option value="">-- Any Registered User --</option>
        </select>
        <button id="btnAuthenticate" onclick="authenticateCredential()">
          <span>Authenticate with FIDO2 Dongle</span>
        </button>
        <div id="authAlert" class="alert-box"></div>
      </div>
    </div>

    <!-- Credentials Table -->
    <div class="card">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <h2>📋 Registered FIDO2 Credentials</h2>
        <button style="width: auto; padding: 6px 12px; font-size: 12px;" onclick="loadCredentials()">↻ Refresh</button>
      </div>
      <table id="credTable">
        <thead>
          <tr>
            <th>User</th>
            <th>Credential ID</th>
            <th>Counter</th>
            <th>Date Registered</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          <tr><td colspan="5" style="text-align:center; color:#777;">Loading credentials...</td></tr>
        </tbody>
      </table>
    </div>

    <!-- Live Audit Logs -->
    <div class="card">
      <h2>📟 Server Audit Trail</h2>
      <div class="log-terminal" id="logTerminal">Loading live audit trail...</div>
    </div>

    <footer style="text-align: center; padding: 16px; font-size: 12px; color: #7a92b0; margin-top: 10px; border-top: 1px solid rgba(255,255,255,0.08);">
      © 2026 Indian Institute of Technology Bombay (भारतीय प्रौद्योगिकी संस्थान बॉम्बे) • Cryptographic Hardware Infrastructure
    </footer>
  </div>

  <script>
    function bufferEncode(value) {
      return btoa(String.fromCharCode(...new Uint8Array(value)))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
    }

    function bufferDecode(value) {
      let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
      while (base64.length % 4) { base64 += "="; }
      const raw = atob(base64);
      const outputArray = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; ++i) { outputArray[i] = raw.charCodeAt(i); }
      return outputArray.buffer;
    }

    async function registerCredential() {
      const username = document.getElementById('regUsername').value.trim();
      const displayName = document.getElementById('regDisplay').value.trim() || username;
      const alertBox = document.getElementById('regAlert');
      const btn = document.getElementById('btnRegister');

      if (!username) {
        showAlert(alertBox, "Please enter a username", true);
        return;
      }

      btn.disabled = true;
      btn.innerHTML = "<span>👉 Press Button B1 on Dongle...</span>";
      showAlert(alertBox, "👉 <strong>Action Required:</strong> The Yellow LED on your STM32 dongle is blinking. Please press the <strong>Blue Push Button (B1)</strong> on the board to confirm registration!", false);

      try {
        const optRes = await fetch('/api/register/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, displayName })
        });
        const options = await optRes.json();
        if (options.error) throw new Error(options.error);

        // Decode binary options
        options.publicKey.challenge = bufferDecode(options.publicKey.challenge);
        options.publicKey.user.id = bufferDecode(options.publicKey.user.id);
        if (options.publicKey.excludeCredentials) {
          options.publicKey.excludeCredentials.forEach(c => { c.id = bufferDecode(c.id); });
        }

        // WebAuthn browser call
        const credential = await navigator.credentials.create({ publicKey: options.publicKey });

        const payload = {
          id: credential.id,
          rawId: bufferEncode(credential.rawId),
          type: credential.type,
          response: {
            clientDataJSON: bufferEncode(credential.response.clientDataJSON),
            attestationObject: bufferEncode(credential.response.attestationObject)
          }
        };

        const verifyRes = await fetch('/api/register/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, displayName, credential: payload })
        });
        const verResult = await verifyRes.json();
        if (verResult.error) throw new Error(verResult.error);

        showAlert(alertBox, `✔ Registration Successful!<br>Credential ID: <code>${verResult.credential_id.substring(0, 24)}...</code>`, false);
        loadCredentials();
        loadLogs();
      } catch (err) {
        showAlert(alertBox, `✖ Registration Failed: ${err.message}`, true);
      } finally {
        btn.disabled = false;
        btn.innerHTML = "<span>Register Connected Security Key</span>";
      }
    }

    async function authenticateCredential() {
      const username = document.getElementById('authSelectUser').value;
      const alertBox = document.getElementById('authAlert');
      const btn = document.getElementById('btnAuthenticate');

      btn.disabled = true;
      btn.innerHTML = "<span>👉 Press Button B1 on Dongle...</span>";
      showAlert(alertBox, "👉 <strong>Action Required:</strong> The Yellow LED on your STM32 dongle is blinking. Please press the <strong>Blue Push Button (B1)</strong> on the board to confirm authentication!", false);

      try {
        const optRes = await fetch('/api/authenticate/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username })
        });
        const options = await optRes.json();
        if (options.error) throw new Error(options.error);

        const sessionId = options.sessionId;
        options.publicKey.challenge = bufferDecode(options.publicKey.challenge);
        if (options.publicKey.allowCredentials) {
          options.publicKey.allowCredentials.forEach(c => { c.id = bufferDecode(c.id); });
        }

        // WebAuthn browser call
        const assertion = await navigator.credentials.get({ publicKey: options.publicKey });

        const payload = {
          id: assertion.id,
          rawId: bufferEncode(assertion.rawId),
          type: assertion.type,
          response: {
            clientDataJSON: bufferEncode(assertion.response.clientDataJSON),
            authenticatorData: bufferEncode(assertion.response.authenticatorData),
            signature: bufferEncode(assertion.response.signature),
            userHandle: assertion.response.userHandle ? bufferEncode(assertion.response.userHandle) : null
          }
        };

        const verifyRes = await fetch('/api/authenticate/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, sessionId, assertion: payload })
        });
        const verResult = await verifyRes.json();
        if (verResult.error) throw new Error(verResult.error);

        showAlert(alertBox, `✔ Authentication Succeeded for <b>${verResult.username}</b> (Counter: ${verResult.sign_count})<br>
          <div class="token-display">2FA Unlock Token: ${verResult.token}</div>`, false);
        loadCredentials();
        loadLogs();
      } catch (err) {
        showAlert(alertBox, `✖ Authentication Failed: ${err.message}`, true);
      } finally {
        btn.disabled = false;
        btn.innerHTML = "<span>Authenticate with FIDO2 Dongle</span>";
      }
    }

    function showAlert(box, message, isError) {
      box.className = isError ? "alert-box alert-error" : "alert-box alert-success";
      box.innerHTML = message;
    }

    async function loadCredentials() {
      try {
        const res = await fetch('/api/credentials');
        const data = await res.json();
        const tbody = document.querySelector('#credTable tbody');
        const select = document.getElementById('authSelectUser');
        tbody.innerHTML = '';
        select.innerHTML = '<option value="">-- Any Registered User --</option>';

        if (!data.credentials || data.credentials.length === 0) {
          tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:#777;">No FIDO2 keys registered yet.</td></tr>';
          return;
        }

        const seenUsers = new Set();
        data.credentials.forEach(c => {
          if (!seenUsers.has(c.username)) {
            seenUsers.add(c.username);
            const opt = document.createElement('option');
            opt.value = c.username;
            opt.textContent = `${c.username} (${c.display_name})`;
            select.appendChild(opt);
          }

          const tr = document.createElement('tr');
          tr.innerHTML = `
            <td><b>${c.username}</b></td>
            <td><code style="color:#90caf9;">${c.cred_id.substring(0, 20)}...</code></td>
            <td>${c.sign_count}</td>
            <td>${c.created_at}</td>
            <td><button class="btn-del" onclick="deleteCred('${c.username}', '${c.cred_id}')">Delete</button></td>
          `;
          tbody.appendChild(tr);
        });
      } catch (e) {
        console.error("Failed to load credentials:", e);
      }
    }

    async function deleteCred(username, credId) {
      if (!confirm(`Delete credential for ${username}?`)) return;
      await fetch('/api/credentials/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, cred_id: credId })
      });
      loadCredentials();
      loadLogs();
    }

    async function loadLogs() {
      try {
        const res = await fetch('/api/logs');
        const data = await res.json();
        const term = document.getElementById('logTerminal');
        if (data.logs && data.logs.length > 0) {
          term.textContent = data.logs.join('\n');
          term.scrollTop = term.scrollHeight;
        }
      } catch (e) {}
    }

    window.addEventListener('DOMContentLoaded', () => {
      loadCredentials();
      loadLogs();
      setInterval(loadLogs, 3000);
    });
  </script>
</body>
</html>
"""


# ------------------------------------------------------------------------------
# Server Lifecycle Controller
# ------------------------------------------------------------------------------
_server_instance = None
_server_thread = None
_global_store = Fido2Store()
_fido_rp = PublicKeyCredentialRpEntity(name=DEFAULT_RP_NAME, id=DEFAULT_RP_ID)
_global_fido_server = Fido2Server(_fido_rp)

# Bind store and server to handler class
Fido2RequestHandler.store = _global_store
Fido2RequestHandler.server_fido = _global_fido_server


def sync_credentials_from_dongle(client=None) -> int:
    """
    Connects to the STM32 Dongle (or uses provided client) via CCID / Serial,
    reads all FIDO2 credentials stored on the MicroSD card (/FIDO/CREDENTIALS.DAT),
    and updates the local Fido2Store so credentials travel seamlessly across PCs.
    Returns the count of credentials synced.
    """
    global _global_store
    close_client = False
    if client is None:
        try:
            from piv_pkcs11_client import STM32PivClient
            client = STM32PivClient()
            if not client.connect():
                return 0
            close_client = True
        except Exception:
            return 0

    synced = 0
    try:
        creds = client.list_dongle_fido_credentials()
        if creds:
            for c in creds:
                un = c.get("username", "")
                c_id = c.get("cred_id", "")
                c_data = c.get("cred_data", "")
                disp = c.get("display_name", un)
                if un and c_id and c_data:
                    _global_store.add_credential(un, c_data, c_id, disp)
                    synced += 1
            if synced > 0:
                _global_store.log(f"Synced {synced} FIDO2 credential(s) from hardware dongle")
                _global_store.save()
    except Exception as ex:
        print(f"[SYNC ERROR] {ex}")
    finally:
        if close_client:
            try:
                client.disconnect()
            except Exception:
                pass
    return synced


def start_server_thread(host: str = "127.0.0.1", port: int = DEFAULT_PORT):
    """Starts the FIDO2 WebAuthn Server in a background daemon thread."""
    global _server_instance, _server_thread
    if isinstance(host, int):
        port, host = host, "127.0.0.1"
    if _server_instance is not None:
        return True, f"Server already running on http://{host}:{port}"

    try:
        _server_instance = ThreadingHTTPServer((host, port), Fido2RequestHandler)
        _server_thread = threading.Thread(target=_server_instance.serve_forever, daemon=True)
        _server_thread.start()
        _global_store.log(f"FIDO2 WebAuthn Server started on http://{host}:{port}")
        return True, f"Server running on http://{host}:{port}"
    except Exception as e:
        _server_instance = None
        _server_thread = None
        return False, str(e)


def stop_server_thread():
    """Stops the background FIDO2 WebAuthn Server."""
    global _server_instance, _server_thread
    if _server_instance is not None:
        try:
            _server_instance.shutdown()
            _server_instance.server_close()
        except Exception:
            pass
        _server_instance = None
        _server_thread = None
        _global_store.log("FIDO2 WebAuthn Server stopped.")
        return True
    return False


def is_server_running() -> bool:
    return _server_instance is not None


if __name__ == "__main__":
    port = DEFAULT_PORT
    if len(sys.argv) > 1:
        try:
            port = int(sys.argv[1])
        except ValueError:
            pass

    print("=" * 70)
    print(f"  STM32 PIV & FIDO2 WebAuthn Authentication Server")
    print(f"  Web Portal & API listening at: http://localhost:{port}")
    print("=" * 70)
    
    server = ThreadingHTTPServer(("127.0.0.1", port), Fido2RequestHandler)
    _global_store.log(f"Server initialized on port {port}. Press Ctrl+C to terminate.")
    threading.Thread(target=sync_credentials_from_dongle, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.shutdown()
        server.server_close()
        print("Server stopped cleanly.")
