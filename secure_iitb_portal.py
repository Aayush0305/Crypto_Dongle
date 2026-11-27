"""
secure_iitb_portal.py
---------------------
Minimal Password-Protected Static IIT Bombay Academic & Research Web Portal.
Demonstrates hardware dongle web application binding:
1. Serves authentic IIT Bombay styled academic portal at http://localhost:5050.
2. Unauthenticated access is blocked by the Secure Gateway Login page.
3. Login requires physical presence of the STM32 Dongle and verifies the password
   directly against the hardware dongle (via APDU USER_VERIFY).
4. Mid-session disconnect protection: Background heartbeat checks dongle presence.
   If dongle is unplugged, session is immediately revoked and screen auto-locks.
"""

import os
import sys
import json
import time
import secrets
import threading
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import urllib.parse

import secure_bindings
from piv_pkcs11_client import STM32PivClient, HAS_PYSCARD, HAS_SERIAL

if HAS_PYSCARD:
    from smartcard.System import readers
if HAS_SERIAL:
    import serial.tools.list_ports

PORT = 5050
_server_instance = None
_server_thread = None
_server_lock = threading.Lock()

# Session store: token -> { "username": ..., "user_id": ..., "expires": ... }
_active_sessions = {}
_session_lock = threading.Lock()


def is_dongle_connected() -> bool:
    """Check whether STM32 CCID reader or Serial CDC dongle is physically present."""
    if HAS_PYSCARD:
        try:
            r = readers()
            if r:
                return True
        except Exception:
            pass
    if HAS_SERIAL:
        try:
            for p in serial.tools.list_ports.comports():
                if "STMicroelectronics" in p.manufacturer or "0483" in p.hwid or "COM7" in p.device:
                    return True
        except Exception:
            pass
    return False


def verify_session(token: str) -> str:
    """Verify session token and ensure dongle is still connected. Returns username or None."""
    if not token:
        return None
    with _session_lock:
        sess = _active_sessions.get(token)
        if not sess:
            return None
        if time.time() > sess["expires"]:
            del _active_sessions[token]
            return None
        # Enforce physical hardware presence!
        if not is_dongle_connected():
            del _active_sessions[token]
            return None
        return sess["username"]


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


LOGIN_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IIT Bombay — Secure Cryptographic Access Gateway</title>
<style>
  :root {
    --iitb-navy: #0b2545;
    --iitb-gold: #c69214;
    --iitb-blue: #134074;
    --bg-gray: #f4f6f9;
    --card-bg: #ffffff;
    --text-dark: #1e293b;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
  body { background-color: var(--bg-gray); color: var(--text-dark); display: flex; flex-direction: column; min-height: 100vh; }
  
  header {
    background: linear-gradient(135deg, var(--iitb-navy) 0%, var(--iitb-blue) 100%);
    color: white; padding: 18px 30px; display: flex; align-items: center; justify-content: space-between;
    box-shadow: 0 4px 12px rgba(0,0,0,0.15); border-bottom: 4px solid var(--iitb-gold);
  }
  .brand { display: flex; align-items: center; gap: 16px; }
  .crest {
    width: 48px; height: 48px; background: var(--iitb-gold); border-radius: 50%; display: flex;
    align-items: center; justify-content: center; font-weight: 900; font-size: 20px; color: var(--iitb-navy);
    box-shadow: 0 2px 6px rgba(0,0,0,0.2);
  }
  .title-hi { font-size: 14px; opacity: 0.9; }
  .title-en { font-size: 18px; font-weight: 700; letter-spacing: 0.5px; }

  body { background-color: var(--bg-gray); color: var(--text-dark); display: flex; flex-direction: column; min-height: 100vh; position: relative; overflow-x: hidden; }
  body::before {
    content: 'IIT BOMBAY';
    position: fixed;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%) rotate(-25deg);
    font-size: 50px;
    font-weight: 900;
    color: rgba(11, 37, 69, 0.04);
    white-space: nowrap;
    pointer-events: none;
    z-index: 0;
    letter-spacing: 6px;
  }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 30px 20px; position: relative; z-index: 1; }
  .login-card {
    background: var(--card-bg); width: 100%; max-width: 460px; border-radius: 12px;
    box-shadow: 0 10px 25px rgba(0,0,0,0.08); overflow: hidden; border: 1px solid #e2e8f0;
  }
  .card-hdr {
    background: #0f172a; color: white; padding: 22px 25px; text-align: center;
    border-bottom: 2px solid var(--iitb-gold);
  }
  .card-hdr h2 { font-size: 20px; font-weight: 600; margin-bottom: 6px; }
  .card-hdr p { font-size: 13px; color: #94a3b8; }

  .card-body { padding: 28px 25px; }
  .dongle-status-box {
    display: flex; align-items: center; gap: 10px; padding: 10px 14px; border-radius: 8px;
    margin-bottom: 20px; font-size: 13px; font-weight: 600;
  }
  .status-online { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; }
  .status-offline { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
  .dot-online { background: #10b981; box-shadow: 0 0 8px #10b981; }
  .dot-offline { background: #ef4444; }

  .bound-badge {
    background: #fffbeb; color: #92400e; border: 1px solid #fde68a;
    padding: 8px 12px; border-radius: 6px; font-size: 12px; margin-bottom: 18px;
  }

  .form-group { margin-bottom: 16px; }
  label { display: block; font-size: 13px; font-weight: 600; color: #334155; margin-bottom: 6px; }
  input[type="text"], input[type="password"] {
    width: 100%; padding: 10px 14px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 14px;
    outline: none; transition: border-color 0.2s;
  }
  input:focus { border-color: var(--iitb-blue); ring: 2px rgba(19,64,116,0.2); }

  .btn-submit {
    width: 100%; padding: 12px; background: var(--iitb-navy); color: white; border: none;
    border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer;
    transition: background 0.2s; margin-top: 8px; display: flex; align-items: center; justify-content: center; gap: 8px;
  }
  .btn-submit:hover { background: var(--iitb-blue); }
  .btn-submit:disabled { background: #94a3b8; cursor: not-allowed; }

  .msg-box { margin-top: 15px; padding: 10px; border-radius: 6px; font-size: 13px; display: none; }
  .msg-error { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
  .msg-success { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }

  footer { text-align: center; padding: 15px; font-size: 12px; color: #64748b; background: #e2e8f0; }
</style>
</head>
<body>

<header>
  <div class="brand">
    <div class="crest">IITB</div>
    <div>
      <div class="title-hi">भारतीय प्रौद्योगिकी संस्थान बॉम्बे</div>
      <div class="title-en">INDIAN INSTITUTE OF TECHNOLOGY BOMBAY</div>
    </div>
  </div>
  <div style="font-size: 12px; background: rgba(255,255,255,0.15); padding: 5px 12px; border-radius: 20px;">
    Hardware Security Gateway
  </div>
</header>

<main>
  <div class="login-card">
    <div class="card-hdr">
      <h2>🔐 Secure Academic & Research Portal</h2>
      <p>Secure Hardware & Research Portal</p>
    </div>

    <div class="card-body">
      <div id="dongleBadge" class="dongle-status-box status-offline">
        <span class="dot dot-offline" id="statusDot"></span>
        <span id="statusText">Scanning for STM32 Security Dongle...</span>
      </div>

      {{BOUND_NOTICE}}

      <form id="loginForm" onsubmit="handleLogin(event)">
        <div class="form-group">
          <label for="username">Authorized User ID / Username:</label>
          <input type="text" id="username" value="{{BOUND_USER}}" placeholder="e.g. alice" required>
        </div>

        <div class="form-group">
          <label for="password">Hardware Dongle Password / PIN:</label>
          <input type="password" id="password" placeholder="Enter hardware PIN" required>
        </div>

        <button type="submit" id="btnLogin" class="btn-submit">
          <span>Authenticate with Hardware Dongle</span> →
        </button>

        <div id="msgBox" class="msg-box"></div>
      </form>
    </div>
  </div>
</main>

<footer>
  © 2026 Indian Institute of Technology Bombay. Cryptographic Hardware Security Gateway. All rights reserved.
</footer>

<script>
  let isConnected = false;

  async function checkDongleStatus() {
    try {
      const resp = await fetch('/api/dongle-status');
      const data = await resp.json();
      isConnected = data.dongle_connected;
      const badge = document.getElementById('dongleBadge');
      const dot = document.getElementById('statusDot');
      const txt = document.getElementById('statusText');
      const btn = document.getElementById('btnLogin');

      if (isConnected) {
        badge.className = 'dongle-status-box status-online';
        dot.className = 'dot dot-online';
        txt.textContent = '🟢 STM32 Hardware Security Dongle: CONNECTED';
        btn.disabled = false;
      } else {
        badge.className = 'dongle-status-box status-offline';
        dot.className = 'dot dot-offline';
        txt.textContent = '🔴 STM32 Hardware Security Dongle: DISCONNECTED (Plug In)';
        btn.disabled = true;
      }
    } catch(e) {
      console.error(e);
    }
  }

  setInterval(checkDongleStatus, 1500);
  checkDongleStatus();

  async function handleLogin(e) {
    e.preventDefault();
    const u = document.getElementById('username').value.trim();
    const p = document.getElementById('password').value;
    const msg = document.getElementById('msgBox');
    const btn = document.getElementById('btnLogin');

    if (!isConnected) {
      msg.className = 'msg-box msg-error';
      msg.textContent = '❌ Please insert the STM32 Security Dongle into your USB port.';
      msg.style.display = 'block';
      return;
    }

    btn.disabled = true;
    btn.textContent = 'Verifying credentials with Hardware Dongle...';
    msg.style.display = 'none';

    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: u, password: p })
      });
      const data = await res.json();

      if (res.ok && data.success) {
        msg.className = 'msg-box msg-success';
        msg.textContent = '✔ Hardware verification successful! Redirecting to IITB Portal...';
        msg.style.display = 'block';
        setTimeout(() => { window.location.reload(); }, 600);
      } else {
        btn.disabled = false;
        btn.textContent = 'Authenticate with Hardware Dongle →';
        msg.className = 'msg-box msg-error';
        msg.textContent = '❌ ' + (data.error || 'Authentication rejected by security dongle.');
        msg.style.display = 'block';
      }
    } catch(err) {
      btn.disabled = false;
      btn.textContent = 'Authenticate with Hardware Dongle →';
      msg.className = 'msg-box msg-error';
      msg.textContent = 'Communication failure: ' + err.message;
      msg.style.display = 'block';
    }
  }
</script>

</body>
</html>"""

PORTAL_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IIT Bombay — Cryptographic & Research Portal</title>
<style>
  :root {
    --iitb-navy: #0b2545;
    --iitb-gold: #c69214;
    --iitb-blue: #134074;
    --bg-gray: #f8fafc;
    --card-bg: #ffffff;
    --text-dark: #0f172a;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
  body { background-color: var(--bg-gray); color: var(--text-dark); display: flex; flex-direction: column; min-height: 100vh; position: relative; overflow-x: hidden; }
  body::before {
    content: 'IIT BOMBAY';
    position: fixed;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%) rotate(-25deg);
    font-size: 50px;
    font-weight: 900;
    color: rgba(11, 37, 69, 0.04);
    white-space: nowrap;
    pointer-events: none;
    z-index: 0;
    letter-spacing: 6px;
  }

  header {
    background: linear-gradient(135deg, var(--iitb-navy) 0%, var(--iitb-blue) 100%);
    color: white; padding: 15px 35px; display: flex; align-items: center; justify-content: space-between;
    box-shadow: 0 3px 10px rgba(0,0,0,0.12); border-bottom: 4px solid var(--iitb-gold);
    position: relative; z-index: 1;
  }
  .brand { display: flex; align-items: center; gap: 15px; }
  .crest {
    width: 44px; height: 44px; background: var(--iitb-gold); border-radius: 50%; display: flex;
    align-items: center; justify-content: center; font-weight: 900; font-size: 18px; color: var(--iitb-navy);
  }
  .user-badge {
    background: rgba(255,255,255,0.15); border: 1px solid rgba(255,255,255,0.3);
    padding: 6px 14px; border-radius: 20px; font-size: 13px; display: flex; align-items: center; gap: 12px;
  }
  .btn-logout {
    background: #ef4444; color: white; border: none; padding: 5px 12px; border-radius: 6px;
    font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .btn-logout:hover { background: #dc2626; }

  .container { max-width: 1100px; margin: 30px auto; padding: 0 20px; flex: 1; width: 100%; position: relative; z-index: 1; }

  .banner-sec {
    background: white; border-radius: 10px; padding: 24px 30px; margin-bottom: 25px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.04); border-left: 5px solid #10b981;
    display: flex; align-items: center; justify-content: space-between;
  }
  .banner-sec h1 { font-size: 22px; color: var(--iitb-navy); margin-bottom: 4px; }
  .banner-sec p { font-size: 14px; color: #64748b; }

  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 20px; }
  .card {
    background: white; border-radius: 10px; padding: 22px; box-shadow: 0 2px 8px rgba(0,0,0,0.04);
    border: 1px solid #e2e8f0; display: flex; flex-direction: column; justify-content: space-between;
  }
  .card h3 { font-size: 16px; color: var(--iitb-navy); margin-bottom: 10px; display: flex; align-items: center; gap: 8px; }
  .card p { font-size: 13px; color: #475569; line-height: 1.5; margin-bottom: 15px; }
  .meta-tag {
    font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 4px; background: #e0f2fe; color: #0369a1;
    display: inline-block; margin-bottom: 12px;
  }
  .btn-action {
    background: #0f172a; color: white; border: none; padding: 8px 14px; border-radius: 6px;
    font-size: 13px; font-weight: 600; cursor: pointer; text-align: center; text-decoration: none;
  }
  .btn-action:hover { background: var(--iitb-blue); }

  /* Disconnect Overlay Modal */
  #disconnectOverlay {
    display: none; position: fixed; top: 0; left: 0; width: 100vw; height: 100vh;
    background: rgba(15, 23, 42, 0.92); backdrop-filter: blur(8px); z-index: 9999;
    align-items: center; justify-content: center;
  }
  .disconnect-box {
    background: white; border-radius: 12px; padding: 35px 30px; max-width: 480px; text-align: center;
    box-shadow: 0 20px 40px rgba(0,0,0,0.4); border-top: 6px solid #ef4444;
  }
  .disconnect-box h2 { color: #b91c1c; font-size: 22px; margin-bottom: 12px; }
  .disconnect-box p { color: #475569; font-size: 14px; line-height: 1.6; margin-bottom: 20px; }

  footer { text-align: center; padding: 18px; font-size: 12px; color: #64748b; background: #e2e8f0; margin-top: 40px; position: relative; z-index: 1; }
</style>
</head>
<body>

<header>
  <div class="brand">
    <div class="crest">IITB</div>
    <div>
      <div style="font-size: 12px; opacity: 0.85;">भारतीय प्रौद्योगिकी संस्थान बॉम्बे</div>
      <div style="font-size: 16px; font-weight: 700;">Secure Hardware & Research Portal</div>
    </div>
  </div>
  <div class="user-badge">
    <span>● <b>User:</b> {{USERNAME}}</span>
    <span>|</span>
    <span>🛡️ <b>Hardware Verified:</b> Active</span>
    <button class="btn-logout" onclick="handleLogout()">Logout</button>
  </div>
</header>

<div class="container">
  <div class="banner-sec">
    <div>
      <h1>🏛️ IIT Bombay Hardware & Security Research Portal</h1>
      <p>Hardware Cryptographic Engineering, MicroSD Security Vault & VLSI Silicon Labs</p>
    </div>
    <div style="text-align: right; font-size: 12px; color: #059669; font-weight: 600;">
      ● Dongle Session Locked to Physical Token
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <div>
        <span class="meta-tag">VLSI RESEARCH LAB</span>
        <h3>🔬 VLSI & Hardware Cryptographic Accelerators</h3>
        <p>Post-quantum lattice accelerators, hardware AES-256 co-processors, and side-channel resistant ASIC/FPGA cryptographic primitives developed at Hardware Security Labs.</p>
      </div>
      <a href="#" class="btn-action" onclick="alert('Access Authorized! Document ID: IITB-CRYP-2026')">Access Repository Docs</a>
    </div>

    <div class="card">
      <div>
        <span class="meta-tag">EMBEDDED HARDWARE</span>
        <h3>💾 Embedded Systems & Hardware Security Modules (HSM)</h3>
        <p>Direct hardware AES-256 encrypted storage vault utilizing STM32H753 hardware CRYP peripheral and SPI1 MicroSD cryptographic storage.</p>
      </div>
      <a href="#" class="btn-action" onclick="alert('Hardware Vault Link Valid. Use Dongle Client Manager to view personal files.')">View Vault Architecture</a>
    </div>

    <div class="card">
      <div>
        <span class="meta-tag">SILICON TESTBED</span>
        <h3>⚡ EE Cryptographic Hardware & Logic Analyzer Testbed</h3>
        <p>Hardware-in-the-loop logic analyzer testbench, power side-channel analysis (DPA/CPA), and physical fault injection verification lab.</p>
      </div>
      <a href="#" class="btn-action" onclick="alert('SSH Key Certificate Signed with Hardware Dongle Token.')">Request Testbed Access</a>
    </div>

    <div class="card">
      <div>
        <span class="meta-tag">ACADEMIC & LAB RECORDS</span>
        <h3>📚 EE701 / EE603 Cryptographic Hardware Lab & Grades</h3>
        <p>Semester examination records, embedded systems lab evaluations, and confidential faculty grade rosters for Autumn/Spring semesters.</p>
      </div>
      <a href="#" class="btn-action" onclick="alert('Grades roster unlocked for cardholder {{USERNAME}}.')">Open Grades Database</a>
    </div>
  </div>
</div>

<!-- Mid-Session Disconnect Blocker Modal -->
<div id="disconnectOverlay">
  <div class="disconnect-box">
    <h2>⚠️ HARDWARE DONGLE DISCONNECTED!</h2>
    <p>
      The physical STM32 Security Token was removed from the USB port.<br><br>
      In accordance with IIT Bombay Hardware Zero-Trust Security Policy, your session
      has been <b>terminated immediately</b> and confidential intranet access is revoked.
    </p>
    <button class="btn-action" style="width: 100%; background: #b91c1c;" onclick="window.location.reload()">
      Return to Gateway Login
    </button>
  </div>
</div>

<footer>
  © 2026 Indian Institute of Technology Bombay (भारतीय प्रौद्योगिकी संस्थान बॉम्बे). Intranet Portal.
</footer>

<script>
  // Continuous Mid-Session Heartbeat
  async function monitorDonglePresence() {
    try {
      const resp = await fetch('/api/dongle-status');
      const data = await resp.json();

      if (!data.dongle_connected || !data.authenticated) {
        // DONGLE REMOVED MID-SESSION!
        document.getElementById('disconnectOverlay').style.display = 'flex';
      }
    } catch(e) {
      document.getElementById('disconnectOverlay').style.display = 'flex';
    }
  }

  setInterval(monitorDonglePresence, 1500);

  async function handleLogout() {
    await fetch('/api/logout', { method: 'POST' });
    window.location.reload();
  }
</script>

</body>
</html>"""


class IITBPortalHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for IIT Bombay Secure Portal."""

    def log_message(self, format, *args):
        # Suppress noisy HTTP access logs
        pass

    def _get_cookie(self, key: str) -> str:
        cookie_header = self.headers.get("Cookie", "")
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith(f"{key}="):
                return part[len(key) + 1:]
        return ""

    def _send_json(self, status_code: int, data: dict, cookie: str = None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_content: str):
        body = html_content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/dongle-status":
            token = self._get_cookie("iitb_session")
            u = verify_session(token)
            connected = is_dongle_connected()
            binding = secure_bindings.get_binding("iitb_portal")
            bound_u = binding.get("bound_username", "") if binding else ""
            self._send_json(200, {
                "dongle_connected": connected,
                "authenticated": u is not None,
                "username": u or "",
                "bound_user": bound_u
            })
            return

        # Main portal page
        token = self._get_cookie("iitb_session")
        username = verify_session(token)

        if username:
            self._send_html(self._render_portal_page(username))
        else:
            self._send_html(self._render_login_page())

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        content_length = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_length)

        if path == "/api/login":
            try:
                data = json.loads(post_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"success": False, "error": "Invalid JSON format"})
                return

            username = data.get("username", "").strip()
            password = data.get("password", "")

            # 1. Check if hardware dongle is connected
            if not is_dongle_connected():
                self._send_json(403, {
                    "success": False,
                    "error": "Hardware Security Dongle Not Connected. Physical token required to access IIT Bombay portal."
                })
                return

            # 2. Check binding configuration
            binding = secure_bindings.get_binding("iitb_portal")
            if binding and binding.get("status") == "ACTIVE":
                bound_user = binding.get("bound_username", "")
                if bound_user and bound_user.lower() != username.lower():
                    self._send_json(403, {
                        "success": False,
                        "error": f"Access Denied: This portal is bound strictly to user '{bound_user}'."
                    })
                    return

            # 3. Authenticate against STM32 Hardware Dongle via APDU
            client = STM32PivClient(mode='auto', verbose=False)
            if not client.connect():
                self._send_json(500, {"success": False, "error": "Could not establish connection to STM32 Smart Card."})
                return

            try:
                ok, user_or_err = client.client_login(username, password)
                client.disconnect()

                if not ok:
                    self._send_json(401, {
                        "success": False,
                        "error": f"Hardware Authentication Failed: {user_or_err}"
                    })
                    return

                # Authentication succeeded! Create session
                token = secrets.token_hex(24)
                with _session_lock:
                    _active_sessions[token] = {
                        "username": username,
                        "user_id": getattr(user_or_err, "user_id", 0),
                        "expires": time.time() + 3600  # 1 hour
                    }

                cookie = f"iitb_session={token}; Path=/; HttpOnly"
                self._send_json(200, {
                    "success": True,
                    "username": username,
                    "role": getattr(user_or_err, "role", "Student / Researcher")
                }, cookie=cookie)

            except Exception as e:
                client.disconnect()
                self._send_json(500, {"success": False, "error": f"Dongle communication error: {e}"})

        elif path == "/api/logout":
            token = self._get_cookie("iitb_session")
            with _session_lock:
                if token in _active_sessions:
                    del _active_sessions[token]
            cookie = "iitb_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
            self._send_json(200, {"success": True}, cookie=cookie)

        else:
            self._send_json(404, {"error": "Not Found"})

    def _render_login_page(self) -> str:
        binding = secure_bindings.get_binding("iitb_portal")
        bound_user = binding.get("bound_username", "") if binding else ""
        bound_notice = f"<div class='bound-badge'>🔒 Portal Bound to Authorized Cardholder: <b>{bound_user}</b></div>" if bound_user else ""
        return (LOGIN_HTML_TEMPLATE
                .replace("{{BOUND_NOTICE}}", bound_notice)
                .replace("{{BOUND_USER}}", bound_user))

    def _render_portal_page(self, username: str) -> str:
        return PORTAL_HTML_TEMPLATE.replace("{{USERNAME}}", username)


def start_iitb_server(port: int = PORT):
    """Start the IIT Bombay portal HTTP server in background thread."""
    global _server_instance, _server_thread
    with _server_lock:
        if _server_instance is not None:
            return True
        try:
            _server_instance = ThreadingHTTPServer(('127.0.0.1', port), IITBPortalHandler)
            _server_thread = threading.Thread(target=_server_instance.serve_forever, daemon=True)
            _server_thread.start()
            print(f"[IITB PORTAL] Server started at http://localhost:{port}")
            return True
        except Exception as e:
            print(f"[IITB PORTAL] Failed to start server: {e}")
            _server_instance = None
            _server_thread = None
            return False


def stop_iitb_server():
    """Stop the IIT Bombay portal HTTP server."""
    global _server_instance, _server_thread
    with _server_lock:
        if _server_instance is not None:
            try:
                _server_instance.shutdown()
                _server_instance.server_close()
            except Exception:
                pass
            _server_instance = None
            _server_thread = None
            print("[IITB PORTAL] Server stopped.")


def is_iitb_server_running() -> bool:
    """Return True if IIT Bombay portal HTTP server is active."""
    global _server_instance
    with _server_lock:
        return _server_instance is not None


if __name__ == "__main__":
    start_iitb_server(PORT)
    print(f"IIT Bombay Secure Portal running on http://localhost:{PORT} (Press Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_iitb_server()
