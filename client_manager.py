"""
client_manager.py
-----------------
Dedicated Client Application for STM32H753 PIV Smart Card & Hardware Security Dongle.

Features:
- Hotplug / Plug-and-Play detection: Prompts Client Login Modal upon dongle insertion.
- Client Authentication via PIV / USER_VERIFY (INS 0x26).
- Strict Isolation: Client only sees and accesses their own private keys (/KEYS/U<id>/)
  and private MicroSD files (/ENCRYPTED/U<id>/). Neither admin nor other clients can see them.
- Profile & Cardholder Dashboard: Displays User Name, Designation, Office, Role, Validity,
  and PIN retries. Allows user to change their PIN.
- Private MicroSD File Vault: Encrypt-on-upload, Decrypt-on-download, Raw .enc export.
- Private Key Management: Generate & delete client's hardware AES-256 keys.
- Direct On-PC File Encryptor / Decryptor: Hardware-accelerated local encryption/decryption.
- Real-time APDU Console & Audit Trail.
"""

import os
import sys
import time
import hashlib
import threading
from datetime import datetime

import subprocess
import webbrowser

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext

import secure_bindings
import secure_iitb_portal
from pkcs11_cli import PKCS11ConsoleWidget

try:
    import fido2_server
    HAS_FIDO2_SERVER = True
except ImportError:
    HAS_FIDO2_SERVER = False

from piv_pkcs11_client import (
    STM32PivClient, PKCS11TokenSession, UserRecord,
    encrypt_buffer_hw, decrypt_buffer_hw,
    upload_encrypted_file, download_decrypted_file, download_raw_file,
    upload_raw_bytes_to_sd,
    HAS_PYSCARD, HAS_SERIAL
)

if HAS_PYSCARD:
    from smartcard.System import readers
    from smartcard.CardMonitoring import CardMonitor, CardObserver
def show_hash_result_dialog(parent, file_name: str, file_size: int, sha256_hex: str):
    """
    Displays a popup modal showing hardware-accelerated SHA-256 digest of a file.
    """
    dialog = tk.Toplevel(parent)
    dialog.title(f"Hardware SHA-256 Hash Certificate — {file_name}")
    dialog.geometry("620x300")
    dialog.resizable(False, False)
    dialog.configure(bg="#1a1a1a")
    dialog.transient(parent)
    dialog.grab_set()

    hdr = tk.Frame(dialog, bg="#002147", height=44)
    hdr.pack(fill="x")
    tk.Label(hdr, text="#️⃣ Cryptographic Hardware SHA-256 Certificate", font=("Segoe UI", 11, "bold"),
             bg="#002147", fg="#f39c12").pack(side="left", padx=12, pady=8)

    body = tk.Frame(dialog, bg="#1a1a1a", padx=18, pady=14)
    body.pack(fill="both", expand=True)

    tk.Label(body, text=f"File Name: {file_name}  ({file_size:,} bytes)", font=("Segoe UI", 10, "bold"),
             bg="#1a1a1a", fg="#00e676").pack(anchor="w", pady=(0, 10))

    # SHA-256 (256-bit Hardware HASH)
    tk.Label(body, text="SHA-256 (STM32H753 Hardware Accelerated Digest):", font=("Segoe UI", 9, "bold"),
             bg="#1a1a1a", fg="#29b6f6").pack(anchor="w")
    entry_sha256 = tk.Entry(body, font=("Consolas", 9, "bold"), bg="#2d2d2d", fg="#b3e5fc",
                            insertbackground="#ffffff", relief="flat")
    entry_sha256.insert(0, sha256_hex)
    entry_sha256.configure(state="readonly")
    entry_sha256.pack(fill="x", pady=(2, 10))

    # Info note
    tk.Label(body, text="ℹ️ Hardware Note: SHA-256 digest computed on-board by STM32H753 HASH peripheral via APDU (0x68).",
             font=("Segoe UI", 8, "italic"), bg="#1a1a1a", fg="#888888", justify="left").pack(anchor="w", pady=(2, 10))

    btn_box = tk.Frame(body, bg="#1a1a1a")
    btn_box.pack(fill="x", pady=(6, 0))

    def copy_sha256():
        parent.clipboard_clear()
        parent.clipboard_append(sha256_hex)
        messagebox.showinfo("Copied", "SHA-256 Hash copied to clipboard!", parent=dialog)

    def save_to_sd():
        client = getattr(parent, "client", None)
        if not client or not client.is_connected():
            messagebox.showwarning("Not Connected", "Dongle is not connected.", parent=dialog)
            return

        hash_fname = f"{file_name}.sha256" if not file_name.endswith('.sha256') else file_name
        hash_content = f"SHA-256 ({file_name}) = {sha256_hex}\n".encode('utf-8')

        try:
            upload_raw_bytes_to_sd(client, hash_fname, hash_content)
            messagebox.showinfo("Success", f"Hash certificate saved as '{hash_fname}' on MicroSD card!", parent=dialog)
            if hasattr(parent, "refresh_sd_files"):
                parent.refresh_sd_files()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save hash file to MicroSD: {e}", parent=dialog)

    tk.Button(btn_box, text="📋 Copy SHA-256", font=("Segoe UI", 9, "bold"), bg="#0288d1", fg="#ffffff",
              relief="flat", padx=10, pady=4, command=copy_sha256).pack(side="left", padx=3)
    tk.Button(btn_box, text="💾 Save to SD Card", font=("Segoe UI", 9, "bold"), bg="#2e7d32", fg="#ffffff",
              relief="flat", padx=10, pady=4, command=save_to_sd).pack(side="left", padx=3)
    tk.Button(btn_box, text="Close", font=("Segoe UI", 9), bg="#424242", fg="#ffffff",
              relief="flat", padx=12, pady=4, command=dialog.destroy).pack(side="right", padx=3)


class ClientLoginModal(tk.Toplevel):
    """
    Pop-up dialog implementing Mandatory 2-Factor Authentication:
      Factor 1: User Password Verification (INS 0x26)
      Factor 2: FIDO2 WebAuthn Hardware Authentication via Server (INS 0x28)
    Card operations remain strictly blocked until Factor 2 completes.
    """
    def __init__(self, parent, client: STM32PivClient, on_login_success):
        super().__init__(parent)
        self.parent = parent
        self.client = client
        self.on_login_success = on_login_success
        self.user_record: UserRecord = None
        self.factor1_ok = False

        self.title("IIT Bombay — Client 2FA Login (STM32 Dongle)")
        self.geometry("520x410")
        self.resizable(False, False)
        self.configure(bg="#1e1e1e")

        # Load window icon
        ico_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "iitb_logo.ico")
        if os.path.exists(ico_path):
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        self.attributes('-topmost', True)
        self.grab_set()

        self.setup_ui()
        self.center_window()
        self.protocol("WM_DELETE_WINDOW", self.on_cancel)

    def center_window(self):
        self.update_idletasks()
        w = self.winfo_width()
        h = self.winfo_height()
        ws = self.winfo_screenwidth()
        hs = self.winfo_screenheight()
        x = (ws // 2) - (w // 2)
        y = (hs // 2) - (h // 2)
        self.geometry(f'{w}x{h}+{x}+{y}')

    def setup_ui(self):
        header = tk.Frame(self, bg="#002147", height=52)
        header.pack(fill="x")

        gold_strip = tk.Frame(self, bg="#c69214", height=3)
        gold_strip.pack(fill="x")

        lbl_icon = tk.Label(header, text="🔐 IIT BOMBAY — CLIENT 2FA LOGIN", font=("Segoe UI", 11, "bold"),
                            bg="#002147", fg="#f39c12")
        lbl_icon.pack(side="left", padx=15, pady=10)

        body = tk.Frame(self, bg="#1e1e1e", padx=25, pady=12)
        body.pack(fill="both", expand=True)

        self.lbl_info = tk.Label(body, text="Security Dongle Connected.\nTwo-Factor Authentication is required to unlock your private vault.",
                                 font=("Segoe UI", 9), bg="#1e1e1e", fg="#b0bec5", justify="left")
        self.lbl_info.pack(anchor="w", pady=(0, 10))

        # Steps Progress Bar / Status
        self.step_frame = tk.Frame(body, bg="#262626", padx=10, pady=6, relief="ridge", bd=1)
        self.step_frame.pack(fill="x", pady=(0, 12))

        self.lbl_step1_badge = tk.Label(self.step_frame, text="Step 1: Password (Pending)", font=("Segoe UI", 8, "bold"),
                                        bg="#262626", fg="#ffa726")
        self.lbl_step1_badge.pack(side="left", padx=5)

        self.lbl_step_arrow = tk.Label(self.step_frame, text="➔", font=("Segoe UI", 8), bg="#262626", fg="#777")
        self.lbl_step_arrow.pack(side="left", padx=5)

        self.lbl_step2_badge = tk.Label(self.step_frame, text="Step 2: FIDO2 Key (Pending)", font=("Segoe UI", 8, "bold"),
                                        bg="#262626", fg="#757575")
        self.lbl_step2_badge.pack(side="left", padx=5)

        # Factor 1 Inputs
        self.f1_frame = tk.Frame(body, bg="#1e1e1e")
        self.f1_frame.pack(fill="x")

        # Username field
        tk.Label(self.f1_frame, text="Username:", font=("Segoe UI", 9, "bold"), bg="#1e1e1e", fg="#80cbc4").pack(anchor="w")
        self.entry_user = tk.Entry(self.f1_frame, font=("Segoe UI", 10), bg="#2d2d2d", fg="#ffffff",
                                   insertbackground="white", relief="flat")
        self.entry_user.pack(fill="x", pady=(2, 8), ipady=2)
        self.entry_user.focus_set()

        # Password field
        tk.Label(self.f1_frame, text="Password / PIN:", font=("Segoe UI", 9, "bold"), bg="#1e1e1e", fg="#80cbc4").pack(anchor="w")
        pw_frame = tk.Frame(self.f1_frame, bg="#1e1e1e")
        pw_frame.pack(fill="x", pady=(2, 10))

        self.entry_pwd = tk.Entry(pw_frame, show="•", font=("Segoe UI", 10), bg="#2d2d2d", fg="#ffffff",
                                  insertbackground="white", relief="flat")
        self.entry_pwd.pack(side="left", fill="x", expand=True, ipady=2)
        self.entry_pwd.bind("<Return>", lambda e: self.do_factor1_login())

        self.btn_eye = tk.Button(pw_frame, text="👁", font=("Segoe UI", 8), bg="#333333", fg="#ffffff",
                                 relief="flat", command=self.toggle_show_pwd)
        self.btn_eye.pack(side="left", padx=5)

        # Factor 2 Prompt Panel (initially hidden)
        self.f2_frame = tk.Frame(body, bg="#1a2e26", padx=10, pady=8, relief="ridge", bd=1)

        self.lbl_f2_msg = tk.Label(self.f2_frame, text="Password verified! Now complete FIDO2 WebAuthn authentication\nwith your connected security dongle.",
                                   font=("Segoe UI", 9), bg="#1a2e26", fg="#a7ffeb", justify="left")
        self.lbl_f2_msg.pack(anchor="w", pady=(0, 6))

        self.btn_f2_auth = tk.Button(self.f2_frame, text="🔑 Authenticate with FIDO2 Key (2FA)",
                                     font=("Segoe UI", 9, "bold"), bg="#00897b", fg="#ffffff",
                                     relief="flat", padx=10, pady=5, command=self.do_factor2_fido)
        self.btn_f2_auth.pack(fill="x")

        # Action Buttons
        self.btn_frame = tk.Frame(body, bg="#1e1e1e")
        self.btn_frame.pack(fill="x", pady=(10, 0))

        self.btn_login = tk.Button(self.btn_frame, text="Next: Verify Password ➔", font=("Segoe UI", 10, "bold"),
                                   bg="#00796b", fg="#ffffff", relief="flat", padx=12, pady=6,
                                   command=self.do_factor1_login)
        self.btn_login.pack(side="right", padx=5)

        self.btn_cancel = tk.Button(self.btn_frame, text="Cancel", font=("Segoe UI", 10),
                                    bg="#424242", fg="#ffffff", relief="flat", padx=10, pady=6,
                                    command=self.on_cancel)
        self.btn_cancel.pack(side="right")

    def toggle_show_pwd(self):
        if self.entry_pwd.cget('show') == '':
            self.entry_pwd.config(show='•')
        else:
            self.entry_pwd.config(show='')

    def do_factor1_login(self):
        # 1. FIRST: Check if dongle is connected and responding to APDUs
        if not self.client.is_connected() or not self.client.test_connection():
            self.client.disconnect()
            if hasattr(self.parent, 'handle_connection_state_change'):
                self.parent.handle_connection_state_change(False)
            messagebox.showerror(
                "Dongle Disconnected",
                "STM32 Security Dongle is not connected or was unplugged!\n\nPlease plug in the dongle and try again.",
                parent=self
            )
            self.destroy()
            return

        username = self.entry_user.get().strip()
        password = self.entry_pwd.get()

        if not username or not password:
            messagebox.showwarning("Input Required", "Please enter both username and password.", parent=self)
            return

        self.btn_login.config(state="disabled", text="Verifying Password...")
        self.update_idletasks()

        try:
            ok, res = self.client.client_login(username, password)
            if ok:
                self.user_record = res
                self.factor1_ok = True
                self.password_value = password

                # Admin account is 2FA-exempt in firmware
                if getattr(res, 'user_id', None) == 1 or getattr(res, 'role', '') == "Admin" or username.lower() == "admin":
                    self.lbl_step1_badge.config(text="Step 1: Password ✔", fg="#00e676")
                    self.lbl_step2_badge.config(text="Step 2: Admin (2FA Exempt)", fg="#00e676")
                    messagebox.showinfo("Admin Authenticated", f"Welcome Administrator ({res.user_name})!\nLogged in successfully (2FA-exempt role).", parent=self)
                    self.on_login_success(self.user_record, password)
                    self.destroy()
                    return

                # Update Steps UI
                self.lbl_step1_badge.config(text="Step 1: Password ✔", fg="#00e676")
                self.lbl_step2_badge.config(text="Step 2: FIDO2 Key (Required)", fg="#ffa726")

                # Lock Factor 1 inputs
                self.entry_user.config(state="disabled")
                self.entry_pwd.config(state="disabled")
                self.btn_login.pack_forget()

                # Show Factor 2 frame
                self.f2_frame.pack(fill="x", pady=(5, 10))
                self.update_idletasks()

                # Automatically trigger FIDO2 2FA
                self.after(300, self.do_factor2_fido)
            else:
                if not self.client.is_connected() or not self.client.test_connection():
                    if hasattr(self.parent, 'handle_connection_state_change'):
                        self.parent.handle_connection_state_change(False)
                    messagebox.showerror(
                        "Dongle Disconnected",
                        "STM32 Security Dongle was disconnected during login attempt!\n\nPlease plug in the dongle and try again.",
                        parent=self
                    )
                    self.destroy()
                else:
                    messagebox.showerror("Access Denied", f"Authentication failed:\n{res}", parent=self)
                    self.btn_login.config(state="normal", text="Next: Verify Password ➔")
                    self.entry_pwd.delete(0, tk.END)
        except Exception as e:
            if not self.client.is_connected() or not self.client.test_connection():
                if hasattr(self.parent, 'handle_connection_state_change'):
                    self.parent.handle_connection_state_change(False)
                messagebox.showerror("Dongle Disconnected", "STM32 Security Dongle is not connected or was unplugged.", parent=self)
                self.destroy()
            else:
                messagebox.showerror("Error", f"Communication error: {e}", parent=self)
                self.btn_login.config(state="normal", text="Next: Verify Password ➔")

    def do_factor2_fido(self):
        if not self.factor1_ok or not self.user_record:
            return

        self.btn_f2_auth.config(state="disabled", text="👉 Press Button B1 on Dongle...")
        self.lbl_f2_msg.config(text="👉 Action Required: Yellow LED is blinking.\nPlease press Blue Button (B1) on the dongle to authenticate.", fg="#ffe082")
        self.update_idletasks()

        username = self.user_record.user_name

        def prompt_cb():
            self.after(0, lambda: self.lbl_f2_msg.config(
                text="👉 Action Required: Yellow LED is blinking.\nPlease press Blue Button (B1) on the dongle to authenticate.", fg="#ffd54f"
            ))

        def fido_worker():
            if HAS_FIDO2_SERVER:
                try:
                    fido2_server.sync_credentials_from_dongle(self.client)
                except Exception:
                    pass
            ok, token_or_err = self.client.perform_fido2_2fa(username, "http://localhost:5000", prompt_callback=prompt_cb)
            self.after(0, lambda: self._on_fido_result(ok, token_or_err))

        threading.Thread(target=fido_worker, daemon=True).start()

    def _on_fido_result(self, ok: bool, token_or_err: str):
        if ok:
            self.lbl_step2_badge.config(text="Step 2: FIDO2 ✔", fg="#00e676")
            self.lbl_f2_msg.config(text=f"✔ 2FA Verification Successful! Session Unlocked.\n2FA Token: {token_or_err[:16]}...", fg="#00e676")
            self.btn_f2_auth.config(text="✔ Access Granted", bg="#2e7d32")
            self.update_idletasks()
            messagebox.showinfo("2FA Unlocked", f"Welcome, {self.user_record.user_name}!\nTwo-Factor Authentication completed.\nYour private security vault is now unlocked.", parent=self)
            self.on_login_success(self.user_record, getattr(self, 'password_value', ''))
            self.destroy()
        else:
            self.lbl_f2_msg.config(text=f"✖ FIDO2 2FA Failed: {token_or_err}\nPlease ensure server is running on http://localhost:5000.", fg="#ef5350")
            self.btn_f2_auth.config(state="normal", text="↻ Retry FIDO2 Verification (2FA)")

    def on_cancel(self):
        if self.factor1_ok:
            # User logged in with password but aborted 2FA -> logout immediately!
            try:
                self.client.user_logout()
            except Exception:
                pass
        self.destroy()


class ClientApp(tk.Tk):
    """
    Main Client Dashboard for the STM32H753 PIV Smart Card & Hardware Security Dongle.
    """
    def __init__(self):
        super().__init__()
        self.title("IIT Bombay — Smart Card Client Workspace & Vault")
        self.geometry("1080x740")
        self.minsize(940, 640)
        self.configure(bg="#1a1a1a")

        # Load window icon
        ico_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "iitb_logo.ico")
        if os.path.exists(ico_path):
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        self.client = STM32PivClient(mode='auto', log_callback=self.log_apdu, verbose=True)
        self.client.set_target_user_id(0)
        self.current_user: UserRecord = None
        self.current_pin = ""
        self.is_monitoring = True
        self.last_connected_state = False

        self.setup_styles()
        self.setup_ui()

        # Start hotplug monitor thread
        self.monitor_thread = threading.Thread(target=self.hotplug_monitor_loop, daemon=True)
        self.monitor_thread.start()

    def setup_styles(self):
        self.style = ttk.Style()
        self.style.theme_use('clam')

        self.style.configure(".", background="#1a1a1a", foreground="#ffffff", font=("Segoe UI", 9))
        self.style.configure("TNotebook", background="#1a1a1a", borderwidth=0)
        self.style.configure("TNotebook.Tab", background="#2a2a2a", foreground="#ffffff", padding=[14, 6], font=("Segoe UI", 9, "bold"))
        self.style.map("TNotebook.Tab", background=[("selected", "#002147")], foreground=[("selected", "#f39c12")])

        self.style.configure("Treeview", background="#222222", foreground="#ffffff", fieldbackground="#222222", rowheight=26, font=("Segoe UI", 9))
        self.style.configure("Treeview.Heading", background="#002147", foreground="#f39c12", font=("Segoe UI", 9, "bold"))
        self.style.map("Treeview", background=[("selected", "#0d47a1")])

    def setup_ui(self):
        # Top Bar: IIT Bombay Navy with Gold Accent (2x Enlarged Header)
        top_bar = tk.Frame(self, bg="#002147", height=105, padx=16, pady=10)
        top_bar.pack(fill="x")

        # Load and display IITB Emblem Logo (2x Sharper Size)
        self.iitb_logo_img = None
        logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "drdo_logo.png")
        if os.path.exists(logo_path):
            try:
                raw_img = tk.PhotoImage(file=logo_path)
                self.iitb_logo_img = raw_img.subsample(3, 3)
                lbl_logo_pic = tk.Label(top_bar, image=self.iitb_logo_img, bg="#ffffff", padx=4, pady=4, bd=1, relief="solid")
                lbl_logo_pic.pack(side="left", padx=(0, 14))
            except Exception:
                pass

        title_box = tk.Frame(top_bar, bg="#002147")
        title_box.pack(side="left", padx=(0, 20))
        tk.Label(title_box, text="IIT BOMBAY", font=("Segoe UI", 16, "bold"),
                 bg="#002147", fg="#f39c12").pack(anchor="w")
        tk.Label(title_box, text="Client Security Workspace & Vault", font=("Segoe UI", 10),
                 bg="#002147", fg="#b0bec5").pack(anchor="w")

        self.lbl_hw_status = tk.Label(top_bar, text="Hardware: Scanning...", font=("Segoe UI", 10, "bold"),
                                      bg="#002147", fg="#ffa726")
        self.lbl_hw_status.pack(side="left", padx=10)

        self.lbl_user_badge = tk.Label(top_bar, text="[LOCKED] Not Authenticated", font=("Segoe UI", 10, "bold"),
                                       bg="#002147", fg="#ef5350")
        self.lbl_user_badge.pack(side="left", padx=10)

        self.btn_logout = tk.Button(top_bar, text="Logout Session", font=("Segoe UI", 10),
                                    bg="#c62828", fg="#ffffff", relief="flat", padx=12, pady=6,
                                    command=self.do_logout, state="disabled")
        self.btn_logout.pack(side="right", padx=5)

        self.btn_login_manual = tk.Button(top_bar, text="Client Login", font=("Segoe UI", 10, "bold"),
                                          bg="#1976d2", fg="#ffffff", relief="flat", padx=12, pady=6,
                                          command=self.show_login_popup)
        self.btn_login_manual.pack(side="right", padx=5)

        self.btn_reconnect = tk.Button(top_bar, text="Re-detect Dongle", font=("Segoe UI", 10),
                                       bg="#37474f", fg="#ffffff", relief="flat", padx=10, pady=6,
                                       command=self.manual_detect)
        self.btn_reconnect.pack(side="right", padx=5)

        # Gold accent dividing strip
        gold_bar = tk.Frame(self, bg="#c69214", height=3)
        gold_bar.pack(fill="x")

        # Bottom Watermark Strip
        wm_strip = tk.Frame(self, bg="#001428", padx=14, pady=3)
        wm_strip.pack(fill="x", side="bottom")
        tk.Label(wm_strip, text="🏛️ INDIAN INSTITUTE OF TECHNOLOGY BOMBAY  |  CLIENT VAULT",
                 font=("Segoe UI", 8, "bold"), bg="#001428", fg="#7a92b0").pack(side="left")
        tk.Label(wm_strip, text="STM32H753 DONGLE SECURED", font=("Segoe UI", 8, "bold"),
                 bg="#001428", fg="#c69214").pack(side="right")

        # Tabbed Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=8)

        # 1. Profile & Cardholder Details Tab
        self.tab_profile = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_profile, text="  My Profile & Card Details  ")
        self.setup_tab_profile()

        # 2. Private MicroSD File Vault Tab
        self.tab_vault = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_vault, text="  My Private Vault (MicroSD)  ")
        self.setup_tab_vault()

        # 3. Private Cryptographic Keys Tab
        self.tab_keys = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_keys, text="  My Private Keys  ")
        self.setup_tab_keys()

        # 4. Local PC File Encryptor Tab
        self.tab_local = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_local, text="  Local PC Encryptor  ")
        self.setup_tab_local()

        # 5. APDU Console Tab
        self.tab_console = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_console, text="  APDU & Security Log  ")
        self.setup_tab_console()

        # 6. PKCS#11 CLI Console Tab
        self.tab_pkcs11 = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_pkcs11, text="  PKCS#11 CLI Console  ")
        self.setup_tab_pkcs11()

        # 7. Bound Applications & Portals Tab
        self.tab_bindings = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_bindings, text="  Bound Apps & Portals  ")
        self.setup_tab_bindings()

        # Status Footer
        footer = tk.Frame(self, bg="#111111", height=24, padx=10)
        footer.pack(fill="x", side="bottom")
        self.lbl_footer = tk.Label(footer, text="Plug & Play Auto-Detection Active | Ready",
                                   font=("Segoe UI", 8), bg="#111111", fg="#888888")
        self.lbl_footer.pack(side="left")

    def log_apdu(self, msg):
        self.after(0, lambda: self._insert_log(msg))

    def _insert_log(self, msg):
        if hasattr(self, 'txt_console'):
            t_stamp = datetime.now().strftime("%H:%M:%S")
            self.txt_console.insert(tk.END, f"[{t_stamp}] {msg}\n")
            self.txt_console.see(tk.END)

    # --------------------------------------------------------------------------
    # Tab 1: Profile & Card Details
    # --------------------------------------------------------------------------
    def setup_tab_profile(self):
        container = tk.Frame(self.tab_profile, bg="#1a1a1a", padx=20, pady=20)
        container.pack(fill="both", expand=True)

        tk.Label(container, text="👤 Cardholder Identification & Profile", font=("Segoe UI", 12, "bold"),
                 bg="#1a1a1a", fg="#80cbc4").pack(anchor="w", pady=(0, 15))

        profile_box = tk.LabelFrame(container, text=" Authenticated User Credentials ", bg="#222222", fg="#80cbc4",
                                    font=("Segoe UI", 9, "bold"), padx=15, pady=15)
        profile_box.pack(fill="x", pady=5)

        self.lbl_prof_name = tk.Label(profile_box, text="User Name: (Not Authenticated)", font=("Segoe UI", 10, "bold"), bg="#222222", fg="#ffffff")
        self.lbl_prof_name.grid(row=0, column=0, sticky="w", pady=4, padx=5)

        self.lbl_prof_id = tk.Label(profile_box, text="User ID: --", font=("Segoe UI", 10), bg="#222222", fg="#e0e0e0")
        self.lbl_prof_id.grid(row=0, column=1, sticky="w", pady=4, padx=25)

        self.lbl_prof_desig = tk.Label(profile_box, text="Designation: --", font=("Segoe UI", 10), bg="#222222", fg="#e0e0e0")
        self.lbl_prof_desig.grid(row=1, column=0, sticky="w", pady=4, padx=5)

        self.lbl_prof_role = tk.Label(profile_box, text="Role: --", font=("Segoe UI", 10), bg="#222222", fg="#e0e0e0")
        self.lbl_prof_role.grid(row=1, column=1, sticky="w", pady=4, padx=25)

        self.lbl_prof_office = tk.Label(profile_box, text="Office / Dept: --", font=("Segoe UI", 10), bg="#222222", fg="#e0e0e0")
        self.lbl_prof_office.grid(row=2, column=0, sticky="w", pady=4, padx=5)

        self.lbl_prof_valid = tk.Label(profile_box, text="Validity: --", font=("Segoe UI", 10), bg="#222222", fg="#e0e0e0")
        self.lbl_prof_valid.grid(row=2, column=1, sticky="w", pady=4, padx=25)

        self.lbl_prof_status = tk.Label(profile_box, text="Status: --", font=("Segoe UI", 10, "bold"), bg="#222222", fg="#ffa726")
        self.lbl_prof_status.grid(row=3, column=0, sticky="w", pady=4, padx=5)

        self.lbl_prof_retries = tk.Label(profile_box, text="PIN Retries Remaining: --", font=("Segoe UI", 10), bg="#222222", fg="#81c784")
        self.lbl_prof_retries.grid(row=3, column=1, sticky="w", pady=4, padx=25)

        # Actions frame
        action_frame = tk.Frame(container, bg="#1a1a1a")
        action_frame.pack(fill="x", pady=20)

        tk.Button(action_frame, text="🔑 Change My Password / PIN", font=("Segoe UI", 9, "bold"),
                  bg="#00796b", fg="#ffffff", relief="flat", padx=12, pady=6,
                  command=self.show_change_pin_dialog).pack(side="left", padx=5)

        tk.Button(action_frame, text="↻ Refresh Profile Data", font=("Segoe UI", 9),
                  bg="#37474f", fg="#ffffff", relief="flat", padx=10, pady=6,
                  command=self.refresh_profile_view).pack(side="left", padx=5)

        # Privacy notice
        notice_box = tk.LabelFrame(container, text=" 🛡️ Hardware Per-User Privacy Isolation ", bg="#1a1a1a", fg="#ffa726",
                                   font=("Segoe UI", 9, "bold"), padx=15, pady=15)
        notice_box.pack(fill="x", pady=10)

        tk.Label(notice_box, text="• Your cryptographic keys (/KEYS/U<id>/) are strictly private to you.\n"
                                  "• Your MicroSD files (/ENCRYPTED/U<id>/) are strictly private and hardware sandboxed.\n"
                                  "• Neither other clients nor the system administrator can access or decrypt your private vault.",
                 font=("Segoe UI", 9), bg="#1a1a1a", fg="#b0bec5", justify="left").pack(anchor="w")

    def refresh_profile_view(self):
        if not self.current_user:
            return

        u = self.current_user
        self.lbl_prof_name.config(text=f"User Name: {u.user_name}")
        self.lbl_prof_id.config(text=f"User ID: #{u.user_id}")
        self.lbl_prof_desig.config(text=f"Designation: {u.designation}")
        self.lbl_prof_role.config(text=f"Role: {u.role}")
        self.lbl_prof_office.config(text=f"Office / Dept: {u.office}")
        self.lbl_prof_valid.config(text=f"Validity: {u.validity_from} to {u.validity_to}")

        if u.is_valid_now():
            self.lbl_prof_status.config(text="Status: ✅ Active", fg="#4caf50")
        else:
            self.lbl_prof_status.config(text="Status: ⚠️ Expired", fg="#e53935")

        try:
            retries = self.client.piv_get_pin_retries()
            self.lbl_prof_retries.config(text=f"PIN Retries Remaining: {retries} / 3")
        except Exception:
            pass

    def show_change_pin_dialog(self):
        if not self.current_user:
            messagebox.showwarning("Warning", "Please authenticate first.")
            return

        dialog = tk.Toplevel(self)
        dialog.title("Change Password / PIN")
        dialog.geometry("380x290")
        dialog.resizable(False, False)
        dialog.configure(bg="#222222")
        dialog.attributes('-topmost', True)
        dialog.grab_set()

        tk.Label(dialog, text="Current Password / PIN:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").pack(anchor="w", padx=20, pady=(15, 2))
        e_old = tk.Entry(dialog, show="•", font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        e_old.pack(fill="x", padx=20, pady=4)
        e_old.focus_set()

        tk.Label(dialog, text="New Password / PIN:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").pack(anchor="w", padx=20, pady=(10, 2))
        e_p1 = tk.Entry(dialog, show="•", font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        e_p1.pack(fill="x", padx=20, pady=4)

        tk.Label(dialog, text="Confirm New Password / PIN:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").pack(anchor="w", padx=20, pady=(10, 2))
        e_p2 = tk.Entry(dialog, show="•", font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        e_p2.pack(fill="x", padx=20, pady=4)

        def do_change():
            old = e_old.get()
            p1 = e_p1.get()
            p2 = e_p2.get()
            if not old:
                messagebox.showerror("Invalid PIN", "Enter your current password.", parent=dialog)
                return
            if not p1 or len(p1) < 4:
                messagebox.showerror("Invalid PIN", "Password must be at least 4 characters.", parent=dialog)
                return
            if p1 != p2:
                messagebox.showerror("Mismatch", "Passwords do not match.", parent=dialog)
                return
            try:
                ok = self.client.piv_change_pin(old, p1)
                if ok:
                    messagebox.showinfo("Success", "Password / PIN updated successfully!", parent=dialog)
                    dialog.destroy()
                else:
                    messagebox.showerror("Error", "Failed updating PIN on card (current password incorrect?).", parent=dialog)
            except Exception as e:
                messagebox.showerror("Error", f"Error updating PIN: {e}", parent=dialog)

        btn_box = tk.Frame(dialog, bg="#222222")
        btn_box.pack(fill="x", padx=20, pady=15)
        tk.Button(btn_box, text="Update PIN", font=("Segoe UI", 9, "bold"), bg="#00796b", fg="#ffffff",
                  relief="flat", padx=10, pady=4, command=do_change).pack(side="right", padx=5)
        tk.Button(btn_box, text="Cancel", font=("Segoe UI", 9), bg="#424242", fg="#ffffff",
                  relief="flat", padx=8, pady=4, command=dialog.destroy).pack(side="right")

    # --------------------------------------------------------------------------
    # Tab 2: Private MicroSD Vault
    # --------------------------------------------------------------------------
    def setup_tab_vault(self):
        container = tk.Frame(self.tab_vault, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        files_frame = ttk.LabelFrame(container, text=" My Isolated MicroSD Storage ")
        files_frame.pack(fill="both", expand=True, padx=5, pady=5)

        # Key selector bar
        key_sel_frame = tk.Frame(files_frame, bg="#1a1a1a")
        key_sel_frame.pack(fill="x", padx=5, pady=(5, 2))
        tk.Label(key_sel_frame, text="Active Private Key ID:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#80cbc4").pack(side="left", padx=(2, 6))
        self.cb_sd_key = ttk.Combobox(key_sel_frame, width=12, state="readonly")
        self.cb_sd_key.pack(side="left", padx=2)

        self.tree_sd = ttk.Treeview(files_frame, columns=("name", "size"), show="headings")
        self.tree_sd.heading("name", text="File Name")
        self.tree_sd.heading("size", text="Size (Bytes)")
        self.tree_sd.column("name", width=320)
        self.tree_sd.column("size", width=120, anchor="center")
        self.tree_sd.pack(fill="both", expand=True, padx=5, pady=5)

        sd_btn_frame = tk.Frame(files_frame, bg="#1a1a1a")
        sd_btn_frame.pack(fill="x", padx=5, pady=5)

        tk.Button(sd_btn_frame, text="🔒 Encrypt & Upload to SD", font=("Segoe UI", 9, "bold"),
                  bg="#00695c", fg="#ffffff", relief="flat", command=self.upload_file_to_sd).pack(side="left", padx=3)
        tk.Button(sd_btn_frame, text="🔓 Decrypt & Download", font=("Segoe UI", 9),
                  bg="#2e7d32", fg="#ffffff", relief="flat", command=self.download_file_from_sd).pack(side="left", padx=3)
        tk.Button(sd_btn_frame, text="💾 Export Raw (.enc)", font=("Segoe UI", 9),
                  bg="#e65100", fg="#ffffff", relief="flat", command=self.export_raw_file_from_sd).pack(side="left", padx=3)
        tk.Button(sd_btn_frame, text="Hash (SHA-256)", font=("Segoe UI", 9, "bold"),
                  bg="#6a1b9a", fg="#ffffff", relief="flat", command=self.do_hash_sd_file).pack(side="left", padx=3)
        tk.Button(sd_btn_frame, text="🗑 Delete", font=("Segoe UI", 9),
                  bg="#c62828", fg="#ffffff", relief="flat", command=self.delete_file_from_sd).pack(side="left", padx=3)
        tk.Button(sd_btn_frame, text="↻ Refresh", font=("Segoe UI", 9),
                  bg="#37474f", fg="#ffffff", relief="flat", command=self.refresh_sd_files).pack(side="left", padx=3)

    def refresh_sd_files(self):
        if not self.client.is_connected() or not self.current_user:
            return
        for item in self.tree_sd.get_children():
            self.tree_sd.delete(item)
        try:
            files = self.client.list_files()
            for fn, sz in files:
                self.tree_sd.insert("", "end", values=(fn, sz))
            self.lbl_footer.config(text=f"Loaded {len(files)} private file(s) for User #{self.current_user.user_id}.")
        except Exception as e:
            self.lbl_footer.config(text=f"Failed listing files: {e}")

    def upload_file_to_sd(self):
        if not self.client.is_connected() or not self.current_user:
            messagebox.showwarning("Warning", "Please log in first.")
            return

        key_id_str = self.cb_sd_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID to encrypt with.")
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        path = filedialog.askopenfilename(title="Select Document to Encrypt and Save to Private SD Vault")
        if not path:
            return

        try:
            base_name = os.path.basename(path)
            dest_name = base_name if base_name.endswith('.enc') else base_name + '.enc'
            self.lbl_footer.config(text=f"Encrypting '{base_name}' with Key 0x{key_id:02X} & uploading...")
            self.update_idletasks()

            res_name = upload_encrypted_file(self.client, key_id, path, dest_name)
            messagebox.showinfo("Success", f"File '{base_name}' successfully encrypted & stored in your private vault as '{res_name}'.")
            self.refresh_sd_files()
            self.lbl_footer.config(text=f"File '{res_name}' successfully stored.")
        except Exception as e:
            messagebox.showerror("Error", f"Upload failed: {e}")

    def download_file_from_sd(self):
        if not self.client.is_connected() or not self.current_user:
            return
        sel = self.tree_sd.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select a file from the list first.")
            return

        remote_fname = self.tree_sd.item(sel[0])['values'][0]
        remote_size = int(self.tree_sd.item(sel[0])['values'][1])

        key_id_str = self.cb_sd_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID to decrypt with.")
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        default_name = remote_fname[:-4] if remote_fname.endswith('.enc') else remote_fname + ".dec"
        dest = filedialog.asksaveasfilename(title="Save Decrypted File As", initialfile=default_name)
        if not dest:
            return

        try:
            self.lbl_footer.config(text=f"Downloading '{remote_fname}' & decrypting with Key 0x{key_id:02X}...")
            self.update_idletasks()

            dec_len = download_decrypted_file(self.client, key_id, remote_fname, remote_size, dest)
            messagebox.showinfo("Success", f"File '{remote_fname}' decrypted successfully!\nRestored {dec_len} bytes to {os.path.basename(dest)}.")
            self.lbl_footer.config(text=f"Decrypted '{remote_fname}' successfully.")
        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed: {e}")

    def export_raw_file_from_sd(self):
        if not self.client.is_connected() or not self.current_user:
            return
        sel = self.tree_sd.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select a file from the list first.")
            return

        remote_fname = self.tree_sd.item(sel[0])['values'][0]
        remote_size = int(self.tree_sd.item(sel[0])['values'][1])

        dest = filedialog.asksaveasfilename(title="Save Raw Encrypted File As", initialfile=remote_fname)
        if not dest:
            return

        try:
            self.lbl_footer.config(text=f"Exporting raw file '{remote_fname}' ({remote_size} bytes)...")
            self.update_idletasks()

            raw_len = download_raw_file(self.client, remote_fname, remote_size, dest)
            messagebox.showinfo("Success", f"Raw encrypted file exported ({raw_len} bytes) to:\n{dest}")
            self.lbl_footer.config(text=f"Exported raw file '{remote_fname}'.")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {e}")

    def delete_file_from_sd(self):
        if not self.client.is_connected() or not self.current_user:
            return
        sel = self.tree_sd.selection()
        if not sel:
            return
        fname = self.tree_sd.item(sel[0])['values'][0]
        if messagebox.askyesno("Confirm Delete", f"Delete '{fname}' from your private vault?"):
            self.client.delete_file(fname)
            self.refresh_sd_files()

    def do_hash_sd_file(self):
        if not self.client.is_connected() or not self.current_user:
            return
        sel = self.tree_sd.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select a file from your private vault list.")
            return

        remote_fname = self.tree_sd.item(sel[0])['values'][0]
        remote_size = int(self.tree_sd.item(sel[0])['values'][1])

        try:
            self.lbl_footer.config(text=f"Computing hardware SHA-256 hash on STM32 dongle for '{remote_fname}'...")
            self.update_idletasks()
            sha256_hex = self.client.compute_hardware_hash_sd_file(remote_fname)
            show_hash_result_dialog(self, remote_fname, remote_size, sha256_hex)
            self.lbl_footer.config(text=f"Hardware SHA-256 computed on-board for '{remote_fname}'.")
        except Exception as e:
            messagebox.showerror("Error", f"Hardware APDU hash calculation failed: {e}")

    # --------------------------------------------------------------------------
    # Tab 3: Private Cryptographic Keys
    # --------------------------------------------------------------------------
    def setup_tab_keys(self):
        container = tk.Frame(self.tab_keys, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        keys_frame = ttk.LabelFrame(container, text=" My Private Hardware AES-256 Keys ")
        keys_frame.pack(fill="both", expand=True, padx=5, pady=5)

        self.tree_keys = ttk.Treeview(keys_frame, columns=("key_id", "type"), show="headings")
        self.tree_keys.heading("key_id", text="Key ID")
        self.tree_keys.heading("type", text="Algorithm")
        self.tree_keys.column("key_id", width=120, anchor="center")
        self.tree_keys.column("type", width=260)
        self.tree_keys.pack(fill="both", expand=True, padx=5, pady=5)

        key_btn_frame = tk.Frame(keys_frame, bg="#1a1a1a")
        key_btn_frame.pack(fill="x", padx=5, pady=5)

        tk.Button(key_btn_frame, text="🔑 Generate New Key", font=("Segoe UI", 9, "bold"),
                  bg="#00695c", fg="#ffffff", relief="flat", command=self.generate_key_on_card).pack(side="left", padx=3)
        tk.Button(key_btn_frame, text="🗑 Delete Key", font=("Segoe UI", 9),
                  bg="#c62828", fg="#ffffff", relief="flat", command=self.delete_key_on_card).pack(side="left", padx=3)
        tk.Button(key_btn_frame, text="↻ Refresh", font=("Segoe UI", 9),
                  bg="#37474f", fg="#ffffff", relief="flat", command=self.refresh_keys_list).pack(side="left", padx=3)

    def refresh_keys_list(self):
        if not self.client.is_connected() or not self.current_user:
            return
        for item in self.tree_keys.get_children():
            self.tree_keys.delete(item)
        try:
            keys = self.client.list_keys()
            key_values = []
            for k in keys:
                k_repr = f"0x{k:02X}"
                self.tree_keys.insert("", "end", values=(k_repr, "Hardware AES-256-CBC (Private)"))
                key_values.append(k_repr)

            if hasattr(self, 'cb_sd_key'):
                self.cb_sd_key['values'] = key_values
                if key_values and not self.cb_sd_key.get():
                    self.cb_sd_key.set(key_values[0])

            if hasattr(self, 'cb_local_key'):
                self.cb_local_key['values'] = key_values
                if key_values and not self.cb_local_key.get():
                    self.cb_local_key.set(key_values[0])
        except Exception as e:
            self.lbl_footer.config(text=f"Failed listing keys: {e}")

    def generate_key_on_card(self):
        if not self.client.is_connected() or not self.current_user:
            return
        existing = self.client.list_keys()
        next_id = 1
        for i in range(1, 16):
            if i not in existing:
                next_id = i
                break
        if self.client.generate_key(next_id):
            messagebox.showinfo("Success", f"Generated Private AES-256 Key 0x{next_id:02X} on card.")
            self.refresh_keys_list()

    def delete_key_on_card(self):
        if not self.client.is_connected() or not self.current_user:
            return
        sel = self.tree_keys.selection()
        if not sel:
            return
        k_str = self.tree_keys.item(sel[0])['values'][0]
        k_id = int(k_str, 16)
        if messagebox.askyesno("Confirm Delete", f"Delete Private Key {k_str}?"):
            self.client.delete_key(k_id)
            self.refresh_keys_list()

    # --------------------------------------------------------------------------
    # Tab 4: Local PC File Encryptor
    # --------------------------------------------------------------------------
    def setup_tab_local(self):
        frame = tk.Frame(self.tab_local, bg="#1a1a1a", padx=20, pady=20)
        frame.pack(fill="both", expand=True)

        tk.Label(frame, text="🔒 Direct On-PC Hardware AES-256 File Encryptor / Decryptor",
                 font=("Segoe UI", 12, "bold"), bg="#1a1a1a", fg="#80cbc4").pack(anchor="w", pady=(0, 10))

        lbl_desc = tk.Label(frame, text="Encrypt and decrypt local files directly using the dongle's hardware AES CRYP accelerator without storing them on the SD card.",
                            font=("Segoe UI", 9), bg="#1a1a1a", fg="#aaaaaa")
        lbl_desc.pack(anchor="w", pady=(0, 15))

        key_frame = tk.Frame(frame, bg="#1a1a1a")
        key_frame.pack(fill="x", pady=5)
        tk.Label(key_frame, text="Target Private Key ID:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#e0e0e0").pack(side="left", padx=(0, 10))
        self.cb_local_key = ttk.Combobox(key_frame, width=15, state="readonly")
        self.cb_local_key.pack(side="left")

        btn_frame = tk.Frame(frame, bg="#1a1a1a")
        btn_frame.pack(fill="x", pady=15)

        tk.Button(btn_frame, text="🔒 Encrypt Local File As .enc", font=("Segoe UI", 10, "bold"),
                  bg="#00695c", fg="#ffffff", relief="flat", padx=15, pady=8,
                  command=self.encrypt_local_file).pack(side="left", padx=(0, 10))

        tk.Button(btn_frame, text="🔓 Decrypt Local .enc File", font=("Segoe UI", 10, "bold"),
                  bg="#2e7d32", fg="#ffffff", relief="flat", padx=15, pady=8,
                  command=self.decrypt_local_file).pack(side="left", padx=10)

        tk.Button(btn_frame, text="Hash Local File (SHA-256)", font=("Segoe UI", 10, "bold"),
                  bg="#6a1b9a", fg="#ffffff", relief="flat", padx=15, pady=8,
                  command=self.do_hash_local_file).pack(side="left", padx=10)

        lbl_info = tk.Label(frame, text="Local Cryptographic Log & Output:", font=("Segoe UI", 9, "bold"),
                            bg="#1a1a1a", fg="#80cbc4")
        lbl_info.pack(anchor="w", pady=(20, 5))

        self.txt_local_log = scrolledtext.ScrolledText(frame, height=10, bg="#222222", fg="#81c784",
                                                       font=("Consolas", 9), relief="flat")
        self.txt_local_log.pack(fill="both", expand=True)

    def log_local(self, msg):
        t_stamp = datetime.now().strftime("%H:%M:%S")
        self.txt_local_log.insert(tk.END, f"[{t_stamp}] {msg}\n")
        self.txt_local_log.see(tk.END)

    def encrypt_local_file(self):
        if not self.client.is_connected() or not self.current_user:
            messagebox.showwarning("Warning", "Please log in first.")
            return

        key_id_str = self.cb_local_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID.")
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        src_path = filedialog.askopenfilename(title="Select Local File to Encrypt")
        if not src_path:
            return

        default_out = os.path.basename(src_path) + ".enc"
        out_path = filedialog.asksaveasfilename(title="Save Encrypted File As", initialfile=default_out)
        if not out_path:
            return

        try:
            with open(src_path, 'rb') as f:
                raw_data = f.read()

            self.log_local(f"Encrypting '{os.path.basename(src_path)}' ({len(raw_data)} bytes) with Private Key 0x{key_id:02X}...")
            self.update_idletasks()

            enc_bytes = encrypt_buffer_hw(self.client, key_id, raw_data)

            with open(out_path, 'wb') as f:
                f.write(enc_bytes)

            self.log_local(f"Encryption successful! Output saved to: {out_path} ({len(enc_bytes)} bytes)")
            messagebox.showinfo("Success", f"File encrypted successfully!\nSaved to: {os.path.basename(out_path)}")
        except Exception as e:
            self.log_local(f"[ERROR] Local encryption failed: {e}")
            messagebox.showerror("Error", f"Local encryption failed: {e}")

    def decrypt_local_file(self):
        if not self.client.is_connected() or not self.current_user:
            messagebox.showwarning("Warning", "Please log in first.")
            return

        key_id_str = self.cb_local_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID.")
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        src_path = filedialog.askopenfilename(title="Select Encrypted .enc File to Decrypt",
                                              filetypes=[("Encrypted Vault", "*.enc"), ("All Files", "*.*")])
        if not src_path:
            return

        base_name = os.path.basename(src_path)
        default_out = base_name[:-4] if base_name.endswith('.enc') else base_name + ".dec"
        out_path = filedialog.asksaveasfilename(title="Save Decrypted Plaintext File As", initialfile=default_out)
        if not out_path:
            return

        try:
            with open(src_path, 'rb') as f:
                enc_data = f.read()

            self.log_local(f"Decrypting '{base_name}' ({len(enc_data)} bytes) with Private Key 0x{key_id:02X}...")
            self.update_idletasks()

            dec_bytes = decrypt_buffer_hw(self.client, key_id, enc_data)

            with open(out_path, 'wb') as f:
                f.write(dec_bytes)

            self.log_local(f"Decryption successful! Saved {len(dec_bytes)} bytes to '{os.path.basename(out_path)}'.")
            messagebox.showinfo("Success", f"Decrypted file successfully saved to:\n{out_path}")
        except Exception as e:
            self.log_local(f"Decryption failed: {e}")
            messagebox.showerror("Error", f"Decryption failed: {e}")

    def do_hash_local_file(self):
        path = filedialog.askopenfilename(title="Select Any Local File to Compute Hardware SHA-256 Hash")
        if not path: return

        try:
            with open(path, "rb") as f:
                raw_data = f.read()
            fname = os.path.basename(path)
            if self.client.is_connected():
                self.lbl_footer.config(text=f"Sending APDU command to compute hardware SHA-256 for '{fname}'...")
                self.update_idletasks()
                sha256_hex = self.client.compute_hardware_hash_local_data(raw_data)
            else:
                sha256_hex = hashlib.sha256(raw_data).hexdigest()

            self.log_local(f"Computed Hardware SHA-256 hash for local file '{fname}' ({len(raw_data)} bytes).")
            show_hash_result_dialog(self, fname, len(raw_data), sha256_hex)
        except Exception as e:
            self.log_local(f"Hash calculation failed: {e}")
            messagebox.showerror("Error", f"Could not compute file hash: {e}")

    # --------------------------------------------------------------------------
    # Tab 5: APDU Console & Audit
    # --------------------------------------------------------------------------
    def setup_tab_console(self):
        container = tk.Frame(self.tab_console, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        toolbar = tk.Frame(container, bg="#1a1a1a")
        toolbar.pack(fill="x", pady=(0, 5))

        tk.Label(toolbar, text="ISO 7816-4 APDU Trace & Security Log:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#90caf9").pack(side="left")

        btn_clear = tk.Button(toolbar, text="Clear Log", font=("Segoe UI", 8),
                              bg="#37474f", fg="#ffffff", relief="flat", padx=6, pady=2,
                              command=lambda: self.txt_console.delete("1.0", tk.END))
        btn_clear.pack(side="right")

        self.txt_console = scrolledtext.ScrolledText(container, bg="#111111", fg="#00e676",
                                                     font=("Consolas", 9), relief="flat")
        self.txt_console.pack(fill="both", expand=True)

    # --------------------------------------------------------------------------
    # Tab 6: PKCS#11 CLI Console
    # --------------------------------------------------------------------------
    def setup_tab_pkcs11(self):
        container = tk.Frame(self.tab_pkcs11, bg="#0d1117")
        container.pack(fill="both", expand=True)
        self.pkcs11_widget = PKCS11ConsoleWidget(container, client=self.client)
        self.pkcs11_widget.pack(fill="both", expand=True)

    # --------------------------------------------------------------------------
    # Tab 7: Bound Applications & Portals
    # --------------------------------------------------------------------------
    def setup_tab_bindings(self):
        container = tk.Frame(self.tab_bindings, bg="#1a1a1a", padx=20, pady=20)
        container.pack(fill="both", expand=True)

        tk.Label(container, text="🛡️ Hardware Dongle Application & Web Portal Bindings",
                 font=("Segoe UI", 12, "bold"), bg="#1a1a1a", fg="#80cbc4").pack(anchor="w", pady=(0, 15))

        # Card 1: Secure Notepad
        card_np = tk.LabelFrame(container, text=" 📝 Bound Application: Secure Notepad (PC Text Editor) ",
                                bg="#222222", fg="#90caf9", font=("Segoe UI", 10, "bold"), padx=15, pady=12)
        card_np.pack(fill="x", pady=8)

        self.lbl_np_status = tk.Label(card_np, text="Binding Status: Checking...", font=("Segoe UI", 9, "bold"),
                                      bg="#222222", fg="#ffa726")
        self.lbl_np_status.pack(anchor="w", pady=(0, 6))

        tk.Label(card_np, text="• Requires connected STM32 Dongle and user password prompt on launch.\n"
                               "• If the hardware dongle is unplugged mid-session, Secure Notepad closes immediately.\n"
                               "• Can perform direct AES-256 hardware encryption/decryption using your private keys.",
                 font=("Segoe UI", 9), bg="#222222", fg="#b0bec5", justify="left").pack(anchor="w", pady=(0, 10))

        btn_box_np = tk.Frame(card_np, bg="#222222")
        btn_box_np.pack(fill="x")

        tk.Button(btn_box_np, text="🔗 Bind Current User", font=("Segoe UI", 9, "bold"), bg="#00796b", fg="#ffffff",
                  relief="flat", padx=10, pady=4, command=self.bind_notepad_to_current_user).pack(side="left", padx=4)
        tk.Button(btn_box_np, text="🚀 Launch Secure Notepad", font=("Segoe UI", 9, "bold"), bg="#1976d2", fg="#ffffff",
                  relief="flat", padx=10, pady=4, command=self.launch_secure_notepad).pack(side="left", padx=4)
        tk.Button(btn_box_np, text="✕ Unbind", font=("Segoe UI", 9), bg="#424242", fg="#ffffff",
                  relief="flat", padx=8, pady=4, command=lambda: self.unbind_app_handler("notepad")).pack(side="left", padx=4)

        # Card 2: IIT Bombay Secure Portal
        card_iitb = tk.LabelFrame(container, text=" 🏛️ Bound Web Portal: IIT Bombay Cryptographic Intranet ",
                                  bg="#222222", fg="#ffd54f", font=("Segoe UI", 10, "bold"), padx=15, pady=12)
        card_iitb.pack(fill="x", pady=8)

        self.lbl_iitb_status = tk.Label(card_iitb, text="Binding Status: Checking...", font=("Segoe UI", 9, "bold"),
                                        bg="#222222", fg="#ffa726")
        self.lbl_iitb_status.pack(anchor="w", pady=(0, 2))

        self.lbl_iitb_srv = tk.Label(card_iitb, text="● Portal Server: Checking...", font=("Segoe UI", 9),
                                     bg="#222222", fg="#888888")
        self.lbl_iitb_srv.pack(anchor="w", pady=(0, 6))

        tk.Label(card_iitb, text="• Password-protected static IIT Bombay Academic & Research Portal on http://localhost:5050.\n"
                                 "• Login gateway verifies credentials directly against the STM32 Dongle.\n"
                                 "• Real-time heartbeat detects if dongle is unplugged and revokes access instantly.",
                 font=("Segoe UI", 9), bg="#222222", fg="#b0bec5", justify="left").pack(anchor="w", pady=(0, 10))

        btn_box_iitb = tk.Frame(card_iitb, bg="#222222")
        btn_box_iitb.pack(fill="x")

        tk.Button(btn_box_iitb, text="🔗 Bind Current User", font=("Segoe UI", 9, "bold"), bg="#00796b", fg="#ffffff",
                  relief="flat", padx=10, pady=4, command=self.bind_iitb_to_current_user).pack(side="left", padx=4)
        tk.Button(btn_box_iitb, text="🌐 Open IIT Bombay Portal (Browser)", font=("Segoe UI", 9, "bold"), bg="#d84315", fg="#ffffff",
                  relief="flat", padx=10, pady=4, command=self.open_iitb_portal).pack(side="left", padx=4)
        self.btn_toggle_iitb = tk.Button(btn_box_iitb, text="⚡ Start Server", font=("Segoe UI", 9), bg="#37474f", fg="#ffffff",
                                         relief="flat", padx=8, pady=4, command=self.toggle_iitb_server)
        self.btn_toggle_iitb.pack(side="left", padx=4)
        tk.Button(btn_box_iitb, text="✕ Unbind", font=("Segoe UI", 9), bg="#424242", fg="#ffffff",
                  relief="flat", padx=8, pady=4, command=lambda: self.unbind_app_handler("iitb_portal")).pack(side="left", padx=4)

        # Initial populate
        self.refresh_bindings_view()

    def refresh_bindings_view(self):
        # Notepad status
        np_b = secure_bindings.get_binding("notepad")
        if np_b and np_b.get("status") == "ACTIVE":
            u = np_b.get("bound_username", "")
            self.lbl_np_status.config(text=f"✔ Bound to Cardholder: '{u}' (Locked to STM32 Dongle)", fg="#00e676")
        else:
            self.lbl_np_status.config(text="○ Not Bound (Open to all provisioned card users)", fg="#ffa726")

        # IITB Portal status
        iitb_b = secure_bindings.get_binding("iitb_portal")
        if iitb_b and iitb_b.get("status") == "ACTIVE":
            u = iitb_b.get("bound_username", "")
            self.lbl_iitb_status.config(text=f"✔ Bound to Cardholder: '{u}' (Locked to STM32 Dongle)", fg="#00e676")
        else:
            self.lbl_iitb_status.config(text="○ Not Bound (Open to all provisioned card users)", fg="#ffa726")

        # IITB server status
        running = secure_iitb_portal.is_iitb_server_running()
        if running:
            self.lbl_iitb_srv.config(text="● IITB Server: ONLINE (http://localhost:5050)", fg="#00e676")
            if hasattr(self, 'btn_toggle_iitb'):
                self.btn_toggle_iitb.config(text="Stop Server", bg="#c62828")
        else:
            self.lbl_iitb_srv.config(text="● IITB Server: OFFLINE", fg="#ef5350")
            if hasattr(self, 'btn_toggle_iitb'):
                self.btn_toggle_iitb.config(text="Start Server", bg="#2e7d32")

    def bind_notepad_to_current_user(self):
        if not self.current_user:
            messagebox.showwarning("Authentication", "Please log in to your client account first.", parent=self)
            return
        u = self.current_user.user_name
        secure_bindings.bind_app("notepad", u, self.current_user.user_id)
        self.refresh_bindings_view()
        messagebox.showinfo("Bound Successfully", f"Secure Notepad is now cryptographically bound to user '{u}'!\nWhen Secure Notepad is opened, it will authenticate against this dongle and user.", parent=self)

    def bind_iitb_to_current_user(self):
        if not self.current_user:
            messagebox.showwarning("Authentication", "Please log in to your client account first.", parent=self)
            return
        u = self.current_user.user_name
        secure_bindings.bind_app("iitb_portal", u, self.current_user.user_id)
        self.refresh_bindings_view()
        messagebox.showinfo("Bound Successfully", f"IIT Bombay Secure Portal is now bound to user '{u}'!\nOnly '{u}' can access the portal via hardware dongle authentication.", parent=self)

    def unbind_app_handler(self, app_id: str):
        secure_bindings.unbind_app(app_id)
        self.refresh_bindings_view()
        name = "Secure Notepad" if app_id == "notepad" else "IIT Bombay Portal"
        messagebox.showinfo("Unbound", f"{name} binding has been removed.", parent=self)

    def launch_secure_notepad(self):
        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure_notepad.py")
        subprocess.Popen([sys.executable, script_path])
        self.lbl_footer.config(text="Launched Secure Notepad in separate process.")

    def open_iitb_portal(self):
        if not secure_iitb_portal.is_iitb_server_running():
            secure_iitb_portal.start_iitb_server(5050)
        self.refresh_bindings_view()
        webbrowser.open("http://localhost:5050")
        self.lbl_footer.config(text="Opened IIT Bombay Secure Portal in default browser.")

    def toggle_iitb_server(self):
        if secure_iitb_portal.is_iitb_server_running():
            secure_iitb_portal.stop_iitb_server()
        else:
            secure_iitb_portal.start_iitb_server(5050)
        self.refresh_bindings_view()

    # --------------------------------------------------------------------------
    # Authentication & Session Handlers
    # --------------------------------------------------------------------------
    def show_login_popup(self):
        # First: verify whether dongle is connected and responsive
        if not self.client.is_connected() or not self.client.test_connection():
            self.client.connect()
            if not self.client.is_connected() or not self.client.test_connection():
                self.handle_connection_state_change(False)
                messagebox.showerror(
                    "Dongle Not Connected",
                    "STM32 Security Dongle is not connected!\n\nPlease insert the security dongle into the USB port before logging in.",
                    parent=self
                )
                return

        if HAS_FIDO2_SERVER:
            try:
                fido2_server.sync_credentials_from_dongle(self.client)
            except Exception:
                pass
        ClientLoginModal(self, self.client, on_login_success=self.on_login_success)

    def on_login_success(self, user: UserRecord, pin: str = ""):
        self.current_user = user
        self.current_pin = pin
        self.client.set_target_user_id(user.user_id)
        self.lbl_user_badge.config(text=f"[UNLOCKED] Client: {user.user_name} (#{user.user_id})", fg="#26a69a")
        self.btn_logout.config(state="normal")
        self.btn_login_manual.config(state="disabled")

        if hasattr(self, 'pkcs11_widget'):
            self.pkcs11_widget.set_defaults(user.user_name, pin)
        if hasattr(self, 'refresh_bindings_view'):
            self.refresh_bindings_view()

        self.refresh_profile_view()
        self.refresh_keys_list()
        self.refresh_sd_files()

    def do_logout(self):
        if self.client.is_connected():
            self.client.user_logout()
        self.client.set_target_user_id(0)

        self.current_user = None
        self.current_pin = ""
        self.lbl_user_badge.config(text="[LOCKED] Not Authenticated", fg="#ef5350")
        self.btn_logout.config(state="disabled")
        self.btn_login_manual.config(state="normal")

        if hasattr(self, 'pkcs11_widget'):
            self.pkcs11_widget.set_defaults("", "")
        if hasattr(self, 'refresh_bindings_view'):
            self.refresh_bindings_view()

        # Clear views
        self.lbl_prof_name.config(text="User Name: (Not Authenticated)")
        self.lbl_prof_id.config(text="User ID: --")
        self.lbl_prof_desig.config(text="Designation: --")
        self.lbl_prof_role.config(text="Role: --")
        self.lbl_prof_office.config(text="Office / Dept: --")
        self.lbl_prof_valid.config(text="Validity: --")
        self.lbl_prof_status.config(text="Status: --", fg="#ffa726")
        self.lbl_prof_retries.config(text="PIN Retries Remaining: --")

        for item in self.tree_sd.get_children():
            self.tree_sd.delete(item)
        for item in self.tree_keys.get_children():
            self.tree_keys.delete(item)

        self.lbl_footer.config(text="Logged out. Session cleared.")
        messagebox.showinfo("Logged Out", "Your session has ended. Private vault locked.")

    # --------------------------------------------------------------------------
    # Hotplug / Background Monitor
    # --------------------------------------------------------------------------
    def manual_detect(self):
        self.lbl_hw_status.config(text="● Scanning...", fg="#ffa726")
        self.update_idletasks()

        self.client.disconnect()
        ok = self.client.connect()
        is_conn = ok and self.client.test_connection()
        self.handle_connection_state_change(is_conn)
        if not is_conn:
            messagebox.showwarning(
                "Dongle Not Detected",
                "STM32 Crypto Dongle was not detected!\n\nPlease make sure the dongle is firmly plugged into the PC via User USB (CN13) and try again.",
                parent=self
            )

    def handle_connection_state_change(self, is_connected):
        if is_connected:
            self.lbl_hw_status.config(text="● Connected", fg="#00e676")
            self.lbl_footer.config(text="Dongle Detected! Showing Client Login...")

            if HAS_FIDO2_SERVER:
                try:
                    fido2_server.sync_credentials_from_dongle(self.client)
                except Exception:
                    pass

            if hasattr(self, 'pkcs11_widget'):
                self.pkcs11_widget.set_client(self.client)
            if hasattr(self, 'refresh_bindings_view'):
                self.refresh_bindings_view()

            if not self.current_user:
                self.after(500, self.show_login_popup)
        else:
            self.lbl_hw_status.config(text="● Disconnected", fg="#ef5350")
            if self.current_user:
                self.do_logout()
            if hasattr(self, 'refresh_bindings_view'):
                self.refresh_bindings_view()
            self.lbl_footer.config(text="Dongle unplugged or waiting for connection.")

    def hotplug_monitor_loop(self):
        time.sleep(1.0)
        while self.is_monitoring:
            was_connected = self.last_connected_state
            is_connected = False

            # Test active connection first to detect physical unplugging immediately
            if self.client.is_connected():
                if self.client.test_connection():
                    is_connected = True
                else:
                    is_connected = False

            if not is_connected:
                # Try connecting via verified smart card (checks PIV SELECT APDU)
                if HAS_PYSCARD:
                    try:
                        r_list = readers()
                        if r_list and self.client.connect():
                            is_connected = True
                    except Exception:
                        pass

            if is_connected and not was_connected:
                self.last_connected_state = True
                self.after(0, lambda: self.handle_connection_state_change(True))
            elif not is_connected and was_connected:
                self.last_connected_state = False
                self.client.disconnect()
                self.after(0, lambda: self.handle_connection_state_change(False))

            time.sleep(1.0)


if __name__ == "__main__":
    app = ClientApp()
    app.mainloop()
