"""
admin_manager.py
----------------
PC Administration Software for STM32H753 PIV Smart Card & Hardware Security Vault.

Features:
- Automatic Hotplug / Plug-and-Play Detection on USB insertion
- Admin Login Pop-up Dialog when STM32 microcontroller is plugged in
- Multi-User Management (Add / Remove users with Username, Designation, Password,
  Validity From-To, Office, Role)
- PIV & PKCS#11 Smart Card Status Viewer & Test Suite
- Hardware AES-256 Crypto & MicroSD Storage Vault
- Real-time ISO 7816-4 APDU Console & Audit Log
"""

import os
import sys
import time
import hashlib
import threading
import webbrowser
from datetime import datetime, timedelta

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext

import fido2_server
from pkcs11_cli import PKCS11ConsoleWidget

from piv_pkcs11_client import (
    STM32PivClient, PKCS11TokenSession,
    encrypt_buffer_hw, decrypt_buffer_hw,
    upload_encrypted_file, download_decrypted_file, download_raw_file,
    upload_raw_bytes_to_sd,
    HAS_PYSCARD, HAS_SERIAL
)

try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

if HAS_PYSCARD:
    from smartcard.System import readers
    from smartcard.CardMonitoring import CardMonitor, CardObserver
if HAS_SERIAL:
    import serial.tools.list_ports


def _normalize_user(u):
    if isinstance(u, dict):
        return {
            "user_id": u.get("user_id", 0),
            "user_name": str(u.get("user_name", "")).strip(),
            "designation": str(u.get("designation", "")).strip(),
            "office": str(u.get("office", "")).strip(),
            "role": str(u.get("role", "Standard User")).strip(),
            "validity_from": str(u.get("validity_from", ""))[:10],
            "validity_to": str(u.get("validity_to", ""))[:10],
            "status": str(u.get("status", "ACTIVE")),
            "last_synced": str(u.get("last_synced", datetime.now().strftime("%Y-%m-%d %H:%M")))
        }
    else:
        status_str = "ACTIVE" if (hasattr(u, 'is_valid_now') and u.is_valid_now()) else "EXPIRED"
        return {
            "user_id": getattr(u, 'user_id', 0),
            "user_name": getattr(u, 'user_name', '').strip(),
            "designation": getattr(u, 'designation', '').strip(),
            "office": getattr(u, 'office', '').strip(),
            "role": getattr(u, 'role', 'Standard User').strip(),
            "validity_from": str(getattr(u, 'validity_from', ''))[:10],
            "validity_to": str(getattr(u, 'validity_to', ''))[:10],
            "status": status_str,
            "last_synced": datetime.now().strftime("%Y-%m-%d %H:%M")
        }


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


def load_clients_from_excel(excel_path="dongle_clients.xlsx"):
    """
    Imports and parses client records from an existing Excel ledger file.
    Returns list of dicts: [ { "user_id": ..., "user_name": ..., ... }, ... ]
    """
    if not HAS_OPENPYXL or not os.path.exists(excel_path):
        return []

    try:
        wb = openpyxl.load_workbook(excel_path, data_only=True)
        ws = wb.active
        users = []
        # Header is on row 3, data rows start at row 4
        for r in range(4, ws.max_row + 1):
            uid_val = ws.cell(row=r, column=1).value
            un_val = ws.cell(row=r, column=2).value
            if uid_val is None and (un_val is None or str(un_val).strip() == ""):
                continue

            desig_val = ws.cell(row=r, column=3).value or ""
            office_val = ws.cell(row=r, column=4).value or ""
            role_val = ws.cell(row=r, column=5).value or "Standard User"
            vf_val = str(ws.cell(row=r, column=6).value or "")[:10]
            vt_val = str(ws.cell(row=r, column=7).value or "")[:10]
            status_val = str(ws.cell(row=r, column=8).value or "ACTIVE")
            last_synced = str(ws.cell(row=r, column=9).value or "")

            try:
                uid_int = int(uid_val) if uid_val is not None else 0
            except (ValueError, TypeError):
                uid_int = 0

            users.append({
                "user_id": uid_int,
                "user_name": str(un_val).strip(),
                "designation": str(desig_val).strip(),
                "office": str(office_val).strip(),
                "role": str(role_val).strip(),
                "validity_from": vf_val,
                "validity_to": vt_val,
                "status": status_val,
                "last_synced": last_synced
            })
        return users
    except Exception as e:
        print(f"[EXCEL IMPORT ERROR] {e}")
        return []


def sync_clients_to_excel(users, excel_path="dongle_clients.xlsx", merge=True):
    """
    Synchronizes smart card user profiles to a styled Excel ledger.
    Supports multi-device accumulation by merging with existing entries.
    """
    if not HAS_OPENPYXL:
        return False, "openpyxl is not installed"

    user_dict = {}
    if merge and os.path.exists(excel_path):
        existing = load_clients_from_excel(excel_path)
        for eu in existing:
            k = (eu["user_name"].lower(), eu["office"].lower())
            if eu["user_name"]:
                user_dict[k] = eu

    # Merge current user records
    for u in users:
        nu = _normalize_user(u)
        k = (nu["user_name"].lower(), nu["office"].lower())
        if nu["user_name"]:
            user_dict[k] = nu

    all_users = list(user_dict.values())
    if not all_users:
        all_users = [_normalize_user(u) for u in users]

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Smart Card Clients"

    # Title header
    ws.merge_cells('A1:I1')
    title_cell = ws['A1']
    title_cell.value = "STM32H753 PIV Smart Card - Master Client Ledger"
    title_cell.font = Font(name="Segoe UI", size=14, bold=True, color="FFFFFF")
    title_cell.fill = PatternFill(start_color="1B5E20", end_color="1B5E20", fill_type="solid")
    title_cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 32

    # Subtitle
    ws.merge_cells('A2:I2')
    sub_cell = ws['A2']
    sub_cell.value = f"Synchronized on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Total Registered Users (All Devices): {len(all_users)}"
    sub_cell.font = Font(name="Segoe UI", size=10, italic=True, color="333333")
    sub_cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[2].height = 20

    headers = [
        "User ID", "User Name", "Designation", "Office / Department",
        "Role", "Validity From", "Validity To", "Status", "Last Synced"
    ]

    header_fill = PatternFill(start_color="2E7D32", end_color="2E7D32", fill_type="solid")
    header_font = Font(name="Segoe UI", size=11, bold=True, color="FFFFFF")
    thin_border = Border(
        left=Side(style='thin', color='CCCCCC'),
        right=Side(style='thin', color='CCCCCC'),
        top=Side(style='thin', color='CCCCCC'),
        bottom=Side(style='thin', color='CCCCCC')
    )

    for col_idx, h in enumerate(headers, 1):
        cell = ws.cell(row=3, column=col_idx, value=h)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[3].height = 26

    for r_idx, u in enumerate(all_users, 4):
        status_str = u["status"]
        row_data = [
            u["user_id"],
            u["user_name"],
            u["designation"],
            u["office"],
            u["role"],
            u["validity_from"],
            u["validity_to"],
            status_str,
            u["last_synced"]
        ]
        for col_idx, val in enumerate(row_data, 1):
            cell = ws.cell(row=r_idx, column=col_idx, value=val)
            cell.border = thin_border
            if col_idx in (1, 6, 7, 8):
                cell.alignment = Alignment(horizontal="center", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="left", vertical="center")

            if col_idx == 8:
                if "ACTIVE" in str(status_str).upper():
                    cell.font = Font(name="Segoe UI", color="1B5E20", bold=True)
                else:
                    cell.font = Font(name="Segoe UI", color="C62828", bold=True)
            else:
                cell.font = Font(name="Segoe UI", size=10)
        ws.row_dimensions[r_idx].height = 22

    for col in ws.columns:
        max_len = max(len(str(cell.value or '')) for cell in col)
        col_letter = get_column_letter(col[0].column)
        ws.column_dimensions[col_letter].width = max(max_len + 5, 14)

    try:
        wb.save(excel_path)
        return True, excel_path
    except Exception as e:
        return False, str(e)


class AdminLoginModal(tk.Toplevel):
    """
    Pop-up dialog shown when the STM32 device is plugged into the PC.
    Prompts the administrator to log in with the admin password.
    """
    def __init__(self, parent, on_login_success, client):
        super().__init__(parent)
        self.parent = parent
        self.on_login_success = on_login_success
        self.client = client

        self.title("IIT Bombay — Admin Authentication (STM32 Dongle)")
        self.geometry("480x290")
        self.resizable(False, False)
        self.configure(bg="#1e1e1e")

        # Load window icon
        ico_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "iitb_logo.ico")
        if os.path.exists(ico_path):
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        # Center on screen and keep on top
        self.attributes('-topmost', True)
        self.grab_set()

        self.setup_ui()
        self.center_window()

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
        # Header banner in IITB Navy with gold trim
        header = tk.Frame(self, bg="#002147", height=52)
        header.pack(fill="x")

        gold_strip = tk.Frame(self, bg="#c69214", height=3)
        gold_strip.pack(fill="x")

        lbl_icon = tk.Label(header, text="🏛️ IIT BOMBAY — ADMIN LOGIN", font=("Segoe UI", 11, "bold"),
                            bg="#002147", fg="#f39c12")
        lbl_icon.pack(side="left", padx=15, pady=10)

        # Body container
        body = tk.Frame(self, bg="#1e1e1e", padx=20, pady=15)
        body.pack(fill="both", expand=True)

        lbl_notice = tk.Label(body, text="Dongle Detected! Device Connected.\nPlease enter the Admin Password to manage users.",
                              font=("Segoe UI", 9), bg="#1e1e1e", fg="#e0e0e0", justify="left")
        lbl_notice.pack(anchor="w", pady=(0, 15))

        lbl_pwd = tk.Label(body, text="Administrator Password:", font=("Segoe UI", 9, "bold"),
                           bg="#1e1e1e", fg="#90caf9")
        lbl_pwd.pack(anchor="w")

        pw_frame = tk.Frame(body, bg="#1e1e1e")
        pw_frame.pack(fill="x", pady=5)

        self.entry_pwd = tk.Entry(pw_frame, show="•", font=("Segoe UI", 11), bg="#2d2d2d", fg="#ffffff",
                                  insertbackground="white", relief="flat")
        self.entry_pwd.pack(side="left", fill="x", expand=True, ipady=4)
        self.entry_pwd.focus_set()
        self.entry_pwd.bind("<Return>", lambda e: self.do_login())

        self.btn_toggle_eye = tk.Button(pw_frame, text="👁", font=("Segoe UI", 9), bg="#333333", fg="#ffffff",
                                        relief="flat", command=self.toggle_show_pwd)
        self.btn_toggle_eye.pack(side="left", padx=5)

        # Action Buttons
        btn_frame = tk.Frame(body, bg="#1e1e1e")
        btn_frame.pack(fill="x", pady=(15, 0))

        self.btn_login = tk.Button(btn_frame, text="🔑 Authenticate & Open Dashboard", font=("Segoe UI", 10, "bold"),
                                   bg="#1976d2", fg="#ffffff", relief="flat", padx=10, pady=6,
                                   command=self.do_login)
        self.btn_login.pack(side="right", padx=5)

        self.btn_cancel = tk.Button(btn_frame, text="Cancel", font=("Segoe UI", 10),
                                    bg="#424242", fg="#ffffff", relief="flat", padx=10, pady=6,
                                    command=self.destroy)
        self.btn_cancel.pack(side="right")

    def toggle_show_pwd(self):
        if self.entry_pwd.cget('show') == '':
            self.entry_pwd.config(show='•')
        else:
            self.entry_pwd.config(show='')

    def do_login(self):
        # 1. FIRST: Verify that the dongle is connected and responding to APDUs
        if not self.client.is_connected() or not self.client.test_connection():
            self.client.disconnect()
            if hasattr(self.parent, 'on_dongle_removed'):
                self.parent.on_dongle_removed()
            messagebox.showerror(
                "Dongle Disconnected",
                "STM32 Crypto Dongle is not connected or was unplugged!\n\nPlease plug in the security dongle and try again.",
                parent=self
            )
            self.destroy()
            return

        password = self.entry_pwd.get()
        if not password:
            messagebox.showwarning("Warning", "Please enter the admin password.", parent=self)
            return

        self.btn_login.config(state="disabled", text="Verifying...")
        self.update_idletasks()

        try:
            success = self.client.admin_login(password)
            if success:
                messagebox.showinfo("Success", "Admin authentication successful!", parent=self)
                self.on_login_success()
                self.destroy()
            else:
                # Check if failure was caused by mid-authentication unplugging
                if not self.client.is_connected() or not self.client.test_connection():
                    if hasattr(self.parent, 'on_dongle_removed'):
                        self.parent.on_dongle_removed()
                    messagebox.showerror(
                        "Dongle Disconnected",
                        "STM32 Crypto Dongle was disconnected during login attempt!\n\nPlease plug in the dongle and try again.",
                        parent=self
                    )
                    self.destroy()
                else:
                    messagebox.showerror("Access Denied", "Incorrect Admin Password!\nPlease try again.", parent=self)
                    self.btn_login.config(state="normal", text="🔑 Authenticate & Open Dashboard")
                    self.entry_pwd.delete(0, tk.END)
        except Exception as e:
            if not self.client.is_connected() or not self.client.test_connection():
                if hasattr(self.parent, 'on_dongle_removed'):
                    self.parent.on_dongle_removed()
                messagebox.showerror("Dongle Disconnected", "STM32 Crypto Dongle is not connected or was unplugged.", parent=self)
                self.destroy()
            else:
                messagebox.showerror("Error", f"Failed communicating with smart card: {e}", parent=self)
                self.btn_login.config(state="normal", text="🔑 Authenticate & Open Dashboard")


class AddUserModal(tk.Toplevel):
    """
    Modal dialog to provision a new user on the STM32 Smart Card.
    Captures: User Name, Designation, Password, Validity (From - To), Office, Role.
    """
    def __init__(self, parent, client, on_user_added):
        super().__init__(parent)
        self.parent = parent
        self.client = client
        self.on_user_added = on_user_added

        self.title("Add New Smart Card User")
        self.geometry("520x460")
        self.resizable(False, False)
        self.configure(bg="#222222")

        self.attributes('-topmost', True)
        self.grab_set()

        self.setup_ui()
        self.center_window()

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
        header = tk.Frame(self, bg="#2e7d32", height=45)
        header.pack(fill="x")
        tk.Label(header, text="👤 PROVISION NEW SMART CARD USER", font=("Segoe UI", 11, "bold"),
                 bg="#2e7d32", fg="#ffffff").pack(side="left", padx=15, pady=10)

        form = tk.Frame(self, bg="#222222", padx=25, pady=15)
        form.pack(fill="both", expand=True)

        row = 0

        # Username
        tk.Label(form, text="User Name:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_un = tk.Entry(form, font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_un.grid(row=row, column=1, columnspan=2, sticky="ew", pady=4, padx=5)
        row += 1

        # Designation
        tk.Label(form, text="Designation:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_desig = tk.Entry(form, font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_desig.grid(row=row, column=1, columnspan=2, sticky="ew", pady=4, padx=5)
        row += 1

        # Password
        tk.Label(form, text="User Password / PIN:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_pw = tk.Entry(form, show="•", font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_pw.grid(row=row, column=1, columnspan=2, sticky="ew", pady=4, padx=5)
        row += 1

        # Confirm Password
        tk.Label(form, text="Confirm Password:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_pw2 = tk.Entry(form, show="•", font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_pw2.grid(row=row, column=1, columnspan=2, sticky="ew", pady=4, padx=5)
        row += 1

        # Validity From
        today_str = datetime.now().strftime("%Y-%m-%d")
        tk.Label(form, text="Validity From (YYYY-MM-DD):", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_vf = tk.Entry(form, font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_vf.insert(0, today_str)
        self.entry_vf.grid(row=row, column=1, sticky="ew", pady=4, padx=5)

        btn_today = tk.Button(form, text="Today", font=("Segoe UI", 8), bg="#444444", fg="#ffffff", relief="flat",
                              command=lambda: self.set_entry_text(self.entry_vf, today_str))
        btn_today.grid(row=row, column=2, padx=2)
        row += 1

        # Validity To
        one_year_later = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")
        tk.Label(form, text="Validity To (YYYY-MM-DD):", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_vt = tk.Entry(form, font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_vt.insert(0, one_year_later)
        self.entry_vt.grid(row=row, column=1, sticky="ew", pady=4, padx=5)

        btn_1yr = tk.Button(form, text="+1 Year", font=("Segoe UI", 8), bg="#444444", fg="#ffffff", relief="flat",
                            command=lambda: self.set_entry_text(self.entry_vt, (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")))
        btn_1yr.grid(row=row, column=2, padx=2)
        row += 1

        # Office
        tk.Label(form, text="Office / Department:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.entry_office = tk.Entry(form, font=("Segoe UI", 10), bg="#333333", fg="#ffffff", insertbackground="white")
        self.entry_office.grid(row=row, column=1, columnspan=2, sticky="ew", pady=4, padx=5)
        row += 1

        # Role
        tk.Label(form, text="Role:", font=("Segoe UI", 9, "bold"), bg="#222222", fg="#e0e0e0").grid(row=row, column=0, sticky="w", pady=4)
        self.cb_role = ttk.Combobox(form, values=["Standard User", "Admin"], state="readonly")
        self.cb_role.set("Standard User")
        self.cb_role.grid(row=row, column=1, columnspan=2, sticky="ew", pady=4, padx=5)
        row += 1

        # FIDO2 Option
        self.var_fido2 = tk.BooleanVar(value=True)
        chk_fido = tk.Checkbutton(form, text="Also register FIDO2 WebAuthn Key for user on connected dongle",
                                  variable=self.var_fido2, bg="#222222", fg="#80cbc4",
                                  selectcolor="#333333", font=("Segoe UI", 9, "bold"), activebackground="#222222", activeforeground="#80cbc4",
                                  command=self.toggle_fido_hint)
        chk_fido.grid(row=row, column=0, columnspan=3, sticky="w", pady=(8, 2), padx=2)
        row += 1

        # Prominent Prompt Box instructing user to press Blue Button B1
        self.fido_hint_box = tk.Frame(form, bg="#2d2812", padx=10, pady=8, highlightbackground="#fbc02d", highlightthickness=1)
        self.fido_hint_box.grid(row=row, column=0, columnspan=3, sticky="ew", pady=(2, 8), padx=2)

        self.lbl_fido_prompt = tk.Label(
            self.fido_hint_box,
            text="👉 ACTION REQUIRED: During FIDO2 registration, the Yellow LED on the dongle\nwill blink rapidly. Press the BLUE PUSH BUTTON (B1) on the board to confirm!",
            font=("Segoe UI", 9, "bold"),
            bg="#2d2812",
            fg="#ffd54f",
            justify="left"
        )
        self.lbl_fido_prompt.pack(fill="x", expand=True)
        row += 1

        form.columnconfigure(1, weight=1)

        # Buttons
        btn_frame = tk.Frame(self, bg="#222222", padx=25, pady=15)
        btn_frame.pack(fill="x")

        self.btn_save = tk.Button(btn_frame, text="✔ Save User to Smart Card", font=("Segoe UI", 10, "bold"),
                                  bg="#2e7d32", fg="#ffffff", relief="flat", padx=12, pady=6, command=self.save_user)
        self.btn_save.pack(side="right", padx=5)

        btn_cancel = tk.Button(btn_frame, text="Cancel", font=("Segoe UI", 10),
                               bg="#424242", fg="#ffffff", relief="flat", padx=10, pady=6, command=self.destroy)
        btn_cancel.pack(side="right")

    def toggle_fido_hint(self):
        if self.var_fido2.get():
            self.fido_hint_box.grid()
        else:
            self.fido_hint_box.grid_remove()

    def set_entry_text(self, entry, text):
        entry.delete(0, tk.END)
        entry.insert(0, text)

    def save_user(self):
        un = self.entry_un.get().strip()
        desig = self.entry_desig.get().strip()
        pw = self.entry_pw.get()
        pw2 = self.entry_pw2.get()
        vf = self.entry_vf.get().strip()
        vt = self.entry_vt.get().strip()
        office = self.entry_office.get().strip()
        role = self.cb_role.get().strip()

        if not un or not desig or not pw or not vf or not vt or not office or not role:
            messagebox.showwarning("Missing Fields", "All fields are required!", parent=self)
            return

        if pw != pw2:
            messagebox.showerror("Password Mismatch", "Passwords do not match!", parent=self)
            return

        # Validate date formats
        try:
            datetime.strptime(vf, "%Y-%m-%d")
            datetime.strptime(vt, "%Y-%m-%d")
        except ValueError:
            messagebox.showerror("Date Error", "Dates must be in format YYYY-MM-DD!", parent=self)
            return

        try:
            self.btn_save.config(state="disabled", text="Saving...")
            self.update_idletasks()

            ok, user_id = self.client.add_user(un, desig, pw, vf, vt, office, role)
            if ok:
                fido_msg = ""
                if self.var_fido2.get():
                    self.lbl_fido_prompt.config(
                        text="⏳ Awaiting touch: Yellow LED is blinking!\n👉 PRESS THE BLUE BUTTON (B1) ON THE BOARD NOW...",
                        fg="#00e676"
                    )
                    self.update_idletasks()

                    def prompt_cb():
                        self.after(0, lambda: self.lbl_fido_prompt.config(
                            text="👉 PRESS BLUE BUTTON (B1) ON THE BOARD NOW! (Yellow LED Blinking)",
                            fg="#ff1744"
                        ))

                    f_ok, f_res = self.client.register_fido2_credential(un, f"{un} ({desig})", "http://localhost:5000", prompt_callback=prompt_cb)
                    if f_ok:
                        fido_msg = f"\n\n✔ FIDO2 WebAuthn security key registered! (ID: {f_res[:16]}...)"
                    else:
                        fido_msg = f"\n\n⚠ FIDO2 direct notice: {f_res}"
                        open_browser = messagebox.askyesno(
                            "Register 2FA in Browser Portal?",
                            f"User '{un}' was created on the Smart Card!\n\nHowever, direct FIDO2 interface reported:\n{f_res}\n\nWould you like to open the Browser WebAuthn Portal now to register user '{un}' with one click?",
                            parent=self
                        )
                        if open_browser:
                            webbrowser.open(f"http://localhost:5000/?user={un}")

                # Update cumulative master Excel ledger automatically
                try:
                    all_card_users = self.client.list_users()
                    sync_clients_to_excel(all_card_users, "dongle_clients.xlsx", merge=True)
                except Exception as ex:
                    print(f"[EXCEL SYNC ERROR] {ex}")

                messagebox.showinfo("Success", f"User '{un}' provisioned successfully as User ID #{user_id}!{fido_msg}", parent=self)
                self.on_user_added()
                self.destroy()
            else:
                self.btn_save.config(state="normal", text="✔ Save User to Smart Card")
                messagebox.showerror("Failed", "Failed to add user. Ensure Admin session is active and storage slots are available.", parent=self)
        except Exception as e:
            self.btn_save.config(state="normal", text="✔ Save User to Smart Card")
            messagebox.showerror("Error", f"Error saving user: {e}", parent=self)


class AdminManagerApp(tk.Tk):
    """
    Main Administration Software Application.
    """
    def __init__(self):
        super().__init__()
        self.title("IIT Bombay — Cryptographic Hardware Admin Console")
        self.geometry("1040x740")
        self.minsize(880, 620)
        self.configure(bg="#1a1a1a")

        # Load window icon
        ico_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "iitb_logo.ico")
        if os.path.exists(ico_path):
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        self.client = STM32PivClient(mode='auto', log_callback=self.log_apdu, verbose=True)
        self.client.set_target_user_id(1)
        self.is_admin_authenticated = False
        self.is_monitoring = True
        self.last_connected_state = False

        self.setup_styles()
        self.setup_ui()

        # Start Hotplug monitoring thread
        self.monitor_thread = threading.Thread(target=self.hotplug_monitor_loop, daemon=True)
        self.monitor_thread.start()

        # Auto-start FIDO2 WebAuthn Server in background thread
        fido2_server.start_server_thread()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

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
                lbl_logo_pic.pack(side="left", padx=(4, 14))
            except Exception:
                pass

        title_box = tk.Frame(top_bar, bg="#002147")
        title_box.pack(side="left", padx=(0, 20))
        tk.Label(title_box, text="IIT BOMBAY", font=("Segoe UI", 16, "bold"),
                 bg="#002147", fg="#f39c12").pack(anchor="w")
        tk.Label(title_box, text="Cryptographic Hardware Admin Console", font=("Segoe UI", 10),
                 bg="#002147", fg="#b0bec5").pack(anchor="w")

        self.lbl_hw_status = tk.Label(top_bar, text="* Hardware: Scanning...", font=("Segoe UI", 10, "bold"),
                                      bg="#002147", fg="#ffa726")
        self.lbl_hw_status.pack(side="left", padx=10)

        self.lbl_admin_badge = tk.Label(top_bar, text="[LOCKED] Admin: Locked", font=("Segoe UI", 10, "bold"),
                                        bg="#002147", fg="#ef5350")
        self.lbl_admin_badge.pack(side="left", padx=10)

        self.btn_manual_login = tk.Button(top_bar, text="Admin Login", font=("Segoe UI", 10, "bold"),
                                          bg="#1976d2", fg="#ffffff", relief="flat", padx=14, pady=6,
                                          command=self.show_admin_login_popup)
        self.btn_manual_login.pack(side="right", padx=5)

        self.btn_reconnect = tk.Button(top_bar, text="Re-detect", font=("Segoe UI", 10),
                                       bg="#37474f", fg="#ffffff", relief="flat", padx=12, pady=6,
                                       command=self.manual_detect_dongle)
        self.btn_reconnect.pack(side="right", padx=5)

        # Gold accent dividing strip
        gold_bar = tk.Frame(self, bg="#c69214", height=3)
        gold_bar.pack(fill="x")

        # Bottom Watermark Strip
        wm_strip = tk.Frame(self, bg="#001428", padx=14, pady=3)
        wm_strip.pack(fill="x", side="bottom")
        tk.Label(wm_strip, text="🏛️ INDIAN INSTITUTE OF TECHNOLOGY BOMBAY  |  HARDWARE VAULT",
                 font=("Segoe UI", 8, "bold"), bg="#001428", fg="#7a92b0").pack(side="left")
        tk.Label(wm_strip, text="STM32H753 DONGLE SECURED", font=("Segoe UI", 8, "bold"),
                 bg="#001428", fg="#c69214").pack(side="right")

        # Tabbed Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=8)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=8)

        # 1. User Management Tab
        self.tab_users = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_users, text="  User Management  ")
        self.setup_tab_users()

        # 2. Hardware Storage Vault Tab
        self.tab_vault = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_vault, text="  MicroSD Vault & Keys  ")
        self.setup_tab_vault()

        # 3. FIDO2 / WebAuthn Server Tab
        self.tab_fido2 = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_fido2, text="  FIDO2 / WebAuthn Server  ")
        self.setup_tab_fido2()

        # 4. Local PC File Encryptor Tab
        self.tab_local = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_local, text="  Local PC Encryptor  ")
        self.setup_tab_local()

        # 5. APDU Console Tab
        self.tab_console = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_console, text="  APDU & Audit Console  ")
        self.setup_tab_console()

        # 6. PKCS#11 CLI Console Tab
        self.tab_pkcs11 = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_pkcs11, text="  PKCS#11 CLI Console  ")
        self.setup_tab_pkcs11()

        # Status footer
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
    # Tab 1: User Management
    # --------------------------------------------------------------------------
    def setup_tab_users(self):
        container = tk.Frame(self.tab_users, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        # Toolbar
        toolbar = tk.Frame(container, bg="#1a1a1a")
        toolbar.pack(fill="x", pady=(0, 10))

        tk.Label(toolbar, text="Authorized Smart Card Users:",
                 font=("Segoe UI", 10, "bold"), bg="#1a1a1a", fg="#90caf9").pack(side="left")

        self.lbl_user_table_source = tk.Label(toolbar, text="● Connected Card Users",
                                              font=("Segoe UI", 9, "bold"), bg="#1a1a1a", fg="#00e676")
        self.lbl_user_table_source.pack(side="left", padx=10)

        btn_add = tk.Button(toolbar, text="➕ Add User", font=("Segoe UI", 9, "bold"),
                            bg="#2e7d32", fg="#ffffff", relief="flat", padx=10, pady=4,
                            command=self.show_add_user_popup)
        btn_add.pack(side="right", padx=3)

        btn_change_pwd = tk.Button(toolbar, text="🔑 Change Password", font=("Segoe UI", 9, "bold"),
                                   bg="#1565c0", fg="#ffffff", relief="flat", padx=10, pady=4,
                                   command=self.show_change_password_popup)
        btn_change_pwd.pack(side="right", padx=3)

        btn_remove = tk.Button(toolbar, text="🗑 Remove User", font=("Segoe UI", 9),
                               bg="#c62828", fg="#ffffff", relief="flat", padx=8, pady=4,
                               command=self.do_remove_user)
        btn_remove.pack(side="right", padx=3)

        btn_card = tk.Button(toolbar, text="💳 Card Users", font=("Segoe UI", 9),
                             bg="#455a64", fg="#ffffff", relief="flat", padx=8, pady=4,
                             command=self.refresh_users_list)
        btn_card.pack(side="right", padx=3)

        btn_excel = tk.Button(toolbar, text="📊 Export Excel", font=("Segoe UI", 9),
                              bg="#1b5e20", fg="#ffffff", relief="flat", padx=8, pady=4,
                              command=self.export_excel_ledger)
        btn_excel.pack(side="right", padx=3)

        btn_refresh = tk.Button(toolbar, text="↻ Refresh", font=("Segoe UI", 9),
                                bg="#37474f", fg="#ffffff", relief="flat", padx=8, pady=4,
                                command=self.refresh_users_list)
        btn_refresh.pack(side="right", padx=3)

        # Table
        tree_frame = tk.Frame(container)
        tree_frame.pack(fill="both", expand=True)

        cols = ("id", "username", "designation", "role", "office", "valid_from", "valid_to", "status")
        self.tree_users = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")

        self.tree_users.heading("id", text="ID")
        self.tree_users.heading("username", text="User Name")
        self.tree_users.heading("designation", text="Designation")
        self.tree_users.heading("role", text="Role")
        self.tree_users.heading("office", text="Office / Department")
        self.tree_users.heading("valid_from", text="Valid From")
        self.tree_users.heading("valid_to", text="Valid To")
        self.tree_users.heading("status", text="Validity Status")

        self.tree_users.column("id", width=40, anchor="center")
        self.tree_users.column("username", width=110)
        self.tree_users.column("designation", width=160)
        self.tree_users.column("role", width=100)
        self.tree_users.column("office", width=150)
        self.tree_users.column("valid_from", width=95, anchor="center")
        self.tree_users.column("valid_to", width=95, anchor="center")
        self.tree_users.column("status", width=110, anchor="center")

        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree_users.yview)
        self.tree_users.configure(yscrollcommand=scrollbar.set)

        self.tree_users.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def refresh_users_list(self):
        if not self.client.is_connected():
            return

        for item in self.tree_users.get_children():
            self.tree_users.delete(item)

        try:
            users = self.client.list_users()
            for u in users:
                status = "✅ Active" if u.is_valid_now() else "⚠️ Expired"
                self.tree_users.insert("", "end", values=(
                    u.user_id, u.user_name, u.designation, u.role,
                    u.office, u.validity_from, u.validity_to, status
                ))

            self.lbl_user_table_source.config(
                text=f"● Connected Card Users ({len(users)} on this device)",
                fg="#00e676"
            )

            # Auto-sync cumulatively to Master Excel Ledger on PC
            if HAS_OPENPYXL and users:
                ok, path = sync_clients_to_excel(users, "dongle_clients.xlsx", merge=True)
                if ok:
                    self.lbl_footer.config(text=f"Loaded {len(users)} card user(s) | Cumulative ledger updated in 'dongle_clients.xlsx'")
                else:
                    self.lbl_footer.config(text=f"Loaded {len(users)} user(s) | Excel note: {path}")
            else:
                self.lbl_footer.config(text=f"Loaded {len(users)} user(s) from smart card storage.")
        except Exception as e:
            self.lbl_footer.config(text=f"Failed loading users: {e}")

    def import_excel_ledger(self):
        """
        Imports and displays all users created across multiple devices from the Master Excel ledger.
        """
        path = filedialog.askopenfilename(
            title="Import Client Ledger from Excel",
            filetypes=[("Excel Files", "*.xlsx *.xls"), ("All Files", "*.*")],
            initialfile="dongle_clients.xlsx",
            parent=self
        )
        if not path:
            return

        records = load_clients_from_excel(path)
        if not records:
            messagebox.showinfo("Excel Ledger", f"No client user records found in:\n{path}", parent=self)
            return

        for item in self.tree_users.get_children():
            self.tree_users.delete(item)

        for u in records:
            status = "✅ Active" if "ACTIVE" in str(u.get("status", "")).upper() else "⚠️ Expired"
            self.tree_users.insert("", "end", values=(
                u["user_id"], u["user_name"], u["designation"], u["role"],
                u["office"], u["validity_from"], u["validity_to"], status
            ))

        fname = os.path.basename(path)
        self.lbl_user_table_source.config(
            text=f"🌐 Master Ledger ({fname}) — {len(records)} user(s) across all devices",
            fg="#42a5f5"
        )
        self.lbl_footer.config(text=f"Displaying {len(records)} user(s) created across different devices from '{fname}'")
        messagebox.showinfo(
            "Ledger Imported",
            f"Successfully imported {len(records)} user(s) from Master Excel Ledger:\n{path}\n\nYou can now see all clients created across multiple devices!",
            parent=self
        )

    def export_excel_ledger(self):
        if not self.client.is_connected():
            messagebox.showwarning("Warning", "Dongle is not connected.")
            return
        try:
            users = self.client.list_users()
            path = filedialog.asksaveasfilename(
                title="Export Clients Ledger to Excel",
                defaultextension=".xlsx",
                filetypes=[("Excel Workbook", "*.xlsx"), ("All Files", "*.*")],
                initialfile="dongle_clients.xlsx"
            )
            if not path:
                return
            ok, res = sync_clients_to_excel(users, path)
            if ok:
                messagebox.showinfo("Export Successful", f"Clients ledger exported successfully to:\n{res}")
            else:
                messagebox.showerror("Export Failed", f"Could not write Excel file: {res}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed exporting ledger: {e}")

    def show_add_user_popup(self):
        if not self.client.is_connected():
            messagebox.showwarning("Warning", "Dongle is not connected.")
            return
        if not self.is_admin_authenticated:
            messagebox.showwarning("Admin Authentication Required", "Please log in as Administrator first.")
            self.show_admin_login_popup()
            return

        AddUserModal(self, self.client, on_user_added=self.refresh_users_list)

    def do_remove_user(self):
        if not self.client.is_connected() or not self.is_admin_authenticated:
            messagebox.showwarning("Warning", "Please authenticate as Administrator.")
            return

        sel = self.tree_users.selection()
        if not sel:
            messagebox.showwarning("Selection", "Please select a user to remove.")
            return

        item = self.tree_users.item(sel[0])
        user_id = item['values'][0]
        user_name = item['values'][1]

        if user_id == 1 or user_name == "admin":
            messagebox.showerror("Action Prohibited", "The default Administrator account cannot be deleted.")
            return

        if messagebox.askyesno("Confirm Removal", f"Are you sure you want to remove user '{user_name}' (ID #{user_id}) from the smart card?\n\nThis will permanently delete all private keys, encrypted files, and FIDO2 2FA credentials for this user."):
            try:
                ok = self.client.remove_user(user_id=int(user_id))
                if ok:
                    # Also purge user credentials from hardware dongle and FIDO2 server store
                    try:
                        self.client.delete_dongle_fido_credential(username=user_name)
                    except Exception:
                        pass
                    try:
                        fido2_server._global_store.delete_user_credentials(user_name)
                    except Exception:
                        pass
                    messagebox.showinfo("Success", f"User '{user_name}' and all associated keys, vault files, and 2FA credentials permanently removed.")
                    self.refresh_users_list()
                    if hasattr(self, 'refresh_fido2_table'):
                        self.refresh_fido2_table()
                    if hasattr(self, 'refresh_sd_files'):
                        self.refresh_sd_files()
                    if hasattr(self, 'refresh_keys_list'):
                        self.refresh_keys_list()
                else:
                    messagebox.showerror("Error", "Failed to remove user.")
            except Exception as e:
                messagebox.showerror("Error", f"Error removing user: {e}")

    def show_change_password_popup(self):
        sel = self.tree_users.selection()
        if not sel:
            messagebox.showwarning("Select User", "Please select a user from the table first to change their password.", parent=self)
            return

        item = self.tree_users.item(sel[0])
        vals = item['values']
        user_id = vals[0]
        user_name = str(vals[1]).strip()
        designation = str(vals[2]).strip() if len(vals) > 2 else ""
        role = str(vals[3]).strip() if len(vals) > 3 else "Standard User"
        office = str(vals[4]).strip() if len(vals) > 4 else ""
        vf = str(vals[5]).strip() if len(vals) > 5 else datetime.now().strftime("%Y-%m-%d")
        vt = str(vals[6]).strip() if len(vals) > 6 else (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")

        dialog = tk.Toplevel(self)
        dialog.title(f"Change Password — User '{user_name}' (ID #{user_id})")
        dialog.geometry("440x260")
        dialog.resizable(False, False)
        dialog.configure(bg="#1e1e1e")
        dialog.transient(self)
        dialog.grab_set()

        # Header
        hdr = tk.Frame(dialog, bg="#002147", height=42)
        hdr.pack(fill="x")
        tk.Label(hdr, text=f"🔑 Change Password for User '{user_name}'", font=("Segoe UI", 11, "bold"),
                 bg="#002147", fg="#f39c12").pack(side="left", padx=12, pady=8)

        body = tk.Frame(dialog, bg="#1e1e1e", padx=20, pady=12)
        body.pack(fill="both", expand=True)

        tk.Label(body, text="New Password / PIN:", font=("Segoe UI", 9, "bold"), bg="#1e1e1e", fg="#e0e0e0").grid(row=0, column=0, sticky="w", pady=6)
        entry_pwd1 = tk.Entry(body, show="*", font=("Segoe UI", 10), bg="#2d2d2d", fg="#ffffff", insertbackground="#ffffff", width=24)
        entry_pwd1.grid(row=0, column=1, sticky="w", pady=6, padx=8)

        tk.Label(body, text="Confirm New Password:", font=("Segoe UI", 9, "bold"), bg="#1e1e1e", fg="#e0e0e0").grid(row=1, column=0, sticky="w", pady=6)
        entry_pwd2 = tk.Entry(body, show="*", font=("Segoe UI", 10), bg="#2d2d2d", fg="#ffffff", insertbackground="#ffffff", width=24)
        entry_pwd2.grid(row=1, column=1, sticky="w", pady=6, padx=8)

        def do_update():
            p1 = entry_pwd1.get()
            p2 = entry_pwd2.get()
            if not p1:
                messagebox.showwarning("Warning", "Password cannot be empty!", parent=dialog)
                return
            if p1 != p2:
                messagebox.showerror("Error", "Passwords do not match!", parent=dialog)
                return

            try:
                ok, res_id = self.client.add_user(user_name, designation, p1, vf, vt, office, role)
                if ok:
                    try:
                        all_card_users = self.client.list_users()
                        sync_clients_to_excel(all_card_users, "dongle_clients.xlsx", merge=True)
                    except Exception as ex:
                        print(f"[EXCEL SYNC ERROR] {ex}")

                    messagebox.showinfo("Success", f"Password for user '{user_name}' (ID #{user_id}) updated successfully!", parent=self)
                    dialog.destroy()
                    self.refresh_users_list()
                else:
                    messagebox.showerror("Error", f"Failed to update password for user '{user_name}'. Ensure Admin session is active.", parent=dialog)
            except Exception as e:
                messagebox.showerror("Error", f"Error updating password: {e}", parent=dialog)

        btn_box = tk.Frame(body, bg="#1e1e1e")
        btn_box.grid(row=2, column=0, columnspan=2, sticky="e", pady=(14, 0))

        tk.Button(btn_box, text="Update Password", font=("Segoe UI", 9, "bold"), bg="#1565c0", fg="#ffffff",
                  relief="flat", padx=12, pady=4, command=do_update).pack(side="right", padx=4)
        tk.Button(btn_box, text="Cancel", font=("Segoe UI", 9), bg="#424242", fg="#ffffff",
                  relief="flat", padx=10, pady=4, command=dialog.destroy).pack(side="right", padx=4)

    # --------------------------------------------------------------------------
    # Tab 2: Hardware Vault & Keys
    # --------------------------------------------------------------------------
    def setup_tab_vault(self):
        container = tk.Frame(self.tab_vault, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        # MicroSD Files Frame
        files_frame = ttk.LabelFrame(container, text=" MicroSD Storage (/ENCRYPTED/) ")
        files_frame.pack(side="left", fill="both", expand=True, padx=5)

        # Key selector bar
        key_sel_frame = tk.Frame(files_frame, bg="#1a1a1a")
        key_sel_frame.pack(fill="x", padx=5, pady=(5, 2))
        tk.Label(key_sel_frame, text="Key for Encrypt / Decrypt:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#90caf9").pack(side="left", padx=(2, 6))
        self.cb_sd_key = ttk.Combobox(key_sel_frame, width=12, state="readonly")
        self.cb_sd_key.pack(side="left", padx=2)

        self.tree_sd = ttk.Treeview(files_frame, columns=("name", "size"), show="headings")
        self.tree_sd.heading("name", text="File Name")
        self.tree_sd.heading("size", text="Size (Bytes)")
        self.tree_sd.column("name", width=220)
        self.tree_sd.column("size", width=90, anchor="center")
        self.tree_sd.pack(fill="both", expand=True, padx=5, pady=5)

        sd_btn_frame = tk.Frame(files_frame, bg="#1a1a1a")
        sd_btn_frame.pack(fill="x", padx=5, pady=5)

        tk.Button(sd_btn_frame, text="🔒 Encrypt & Upload", font=("Segoe UI", 9, "bold"), bg="#1565c0", fg="#ffffff",
                  relief="flat", command=self.upload_file_to_sd).pack(side="left", padx=2)
        tk.Button(sd_btn_frame, text="🔓 Decrypt & Download", font=("Segoe UI", 9), bg="#2e7d32", fg="#ffffff",
                  relief="flat", command=self.download_file_from_sd).pack(side="left", padx=2)
        tk.Button(sd_btn_frame, text="💾 Export Raw (.enc)", font=("Segoe UI", 9), bg="#e65100", fg="#ffffff",
                  relief="flat", command=self.export_raw_file_from_sd).pack(side="left", padx=2)
        tk.Button(sd_btn_frame, text="Hash (SHA-256)", font=("Segoe UI", 9, "bold"), bg="#6a1b9a", fg="#ffffff",
                  relief="flat", command=self.do_hash_sd_file).pack(side="left", padx=2)
        tk.Button(sd_btn_frame, text="🗑 Delete", font=("Segoe UI", 9), bg="#c62828", fg="#ffffff",
                  relief="flat", command=self.delete_file_from_sd).pack(side="left", padx=2)
        tk.Button(sd_btn_frame, text="↻ Refresh", font=("Segoe UI", 9), bg="#37474f", fg="#ffffff",
                  relief="flat", command=self.refresh_sd_files).pack(side="left", padx=2)

        # Keys Frame
        keys_frame = ttk.LabelFrame(container, text=" Hardware AES-256 Key Manager ")
        keys_frame.pack(side="right", fill="both", expand=True, padx=5)

        self.tree_keys = ttk.Treeview(keys_frame, columns=("key_id", "type"), show="headings")
        self.tree_keys.heading("key_id", text="Key ID")
        self.tree_keys.heading("type", text="Algorithm")
        self.tree_keys.column("key_id", width=90, anchor="center")
        self.tree_keys.column("type", width=180)
        self.tree_keys.pack(fill="both", expand=True, padx=5, pady=5)

        key_btn_frame = tk.Frame(keys_frame, bg="#1a1a1a")
        key_btn_frame.pack(fill="x", padx=5, pady=5)

        tk.Button(key_btn_frame, text="🔑 Generate Key", font=("Segoe UI", 9), bg="#1565c0", fg="#ffffff",
                  relief="flat", command=self.generate_key_on_card).pack(side="left", padx=2)
        tk.Button(key_btn_frame, text="🗑 Delete Key", font=("Segoe UI", 9), bg="#c62828", fg="#ffffff",
                  relief="flat", command=self.delete_key_on_card).pack(side="left", padx=2)
        tk.Button(key_btn_frame, text="↻ Refresh", font=("Segoe UI", 9), bg="#37474f", fg="#ffffff",
                  relief="flat", command=self.refresh_keys_list).pack(side="left", padx=2)

    def refresh_sd_files(self):
        for item in self.tree_sd.get_children(): self.tree_sd.delete(item)
        if not self.client.is_connected() or not getattr(self, "is_admin_authenticated", False): return
        try:
            files = self.client.list_files()
            for fn, sz in files:
                self.tree_sd.insert("", "end", values=(fn, sz))
        except Exception as e:
            self.lbl_footer.config(text=f"Failed listing files: {e}")

    def upload_file_to_sd(self):
        if not self.client.is_connected() or not getattr(self, "is_admin_authenticated", False):
            messagebox.showwarning("Warning", "Please log in as Admin first.", parent=self)
            return

        key_id_str = self.cb_sd_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID to encrypt with.", parent=self)
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        path = filedialog.askopenfilename(title="Select Document or File to Encrypt onto SD Card")
        if not path: return

        try:
            base_name = os.path.basename(path)
            dest_name = base_name if base_name.endswith('.enc') else base_name + '.enc'
            self.lbl_footer.config(text=f"Encrypting '{base_name}' with Key 0x{key_id:02X} & uploading...")
            self.update_idletasks()

            res_name = upload_encrypted_file(self.client, key_id, path, dest_name)
            messagebox.showinfo("Success", f"File '{base_name}' successfully encrypted with Key 0x{key_id:02X} and stored as '{res_name}' on MicroSD.", parent=self)
            self.refresh_sd_files()
            self.lbl_footer.config(text=f"File '{res_name}' successfully stored on MicroSD.")
        except Exception as e:
            messagebox.showerror("Error", f"Upload/Encryption failed: {e}", parent=self)

    def download_file_from_sd(self):
        if not self.client.is_connected() or not getattr(self, "is_admin_authenticated", False):
            messagebox.showwarning("Warning", "Please log in as Admin first.", parent=self)
            return
        sel = self.tree_sd.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select an encrypted file from the list first.", parent=self)
            return

        remote_fname = self.tree_sd.item(sel[0])['values'][0]
        remote_size = int(self.tree_sd.item(sel[0])['values'][1])

        key_id_str = self.cb_sd_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID to decrypt with.", parent=self)
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        default_name = remote_fname[:-4] if remote_fname.endswith('.enc') else remote_fname + ".dec"
        dest = filedialog.asksaveasfilename(title="Save Decrypted Plaintext File As", initialfile=default_name)
        if not dest: return

        try:
            self.lbl_footer.config(text=f"Downloading '{remote_fname}' & decrypting with Key 0x{key_id:02X}...")
            self.update_idletasks()

            dec_len = download_decrypted_file(self.client, key_id, remote_fname, remote_size, dest)
            messagebox.showinfo("Success", f"File '{remote_fname}' decrypted successfully!\nRestored {dec_len} bytes to {os.path.basename(dest)}.", parent=self)
            self.lbl_footer.config(text=f"Decrypted '{remote_fname}' successfully.")
        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed: {e}", parent=self)

    def export_raw_file_from_sd(self):
        if not self.client.is_connected() or not getattr(self, "is_admin_authenticated", False):
            messagebox.showwarning("Warning", "Please log in as Admin first.", parent=self)
            return
        sel = self.tree_sd.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select a file from the list first.", parent=self)
            return

        remote_fname = self.tree_sd.item(sel[0])['values'][0]
        remote_size = int(self.tree_sd.item(sel[0])['values'][1])

        dest = filedialog.asksaveasfilename(title="Save Raw Encrypted File As", initialfile=remote_fname)
        if not dest: return

        try:
            self.lbl_footer.config(text=f"Exporting raw file '{remote_fname}' ({remote_size} bytes)...")
            self.update_idletasks()

            raw_len = download_raw_file(self.client, remote_fname, remote_size, dest)
            messagebox.showinfo("Success", f"Raw encrypted file exported ({raw_len} bytes) to:\n{dest}", parent=self)
            self.lbl_footer.config(text=f"Exported raw file '{remote_fname}'.")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {e}", parent=self)

    def delete_file_from_sd(self):
        if not self.client.is_connected() or not getattr(self, "is_admin_authenticated", False):
            messagebox.showwarning("Warning", "Please log in as Admin first.", parent=self)
            return
        sel = self.tree_sd.selection()
        if not sel: return
        fname = self.tree_sd.item(sel[0])['values'][0]
        if messagebox.askyesno("Confirm Delete", f"Delete '{fname}' from MicroSD?", parent=self):
            self.client.delete_file(fname)
            self.refresh_sd_files()

    def do_hash_sd_file(self):
        if not self.client.is_connected() or not getattr(self, "is_admin_authenticated", False):
            messagebox.showwarning("Warning", "Please log in as Admin first.", parent=self)
            return
        sel = self.tree_sd.selection()
        if not sel:
            messagebox.showwarning("Warning", "Please select a file from the MicroSD list to compute its hash.", parent=self)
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
            messagebox.showerror("Error", f"Hardware APDU hash calculation failed: {e}", parent=self)

    def refresh_keys_list(self):
        if not self.client.is_connected(): return
        for item in self.tree_keys.get_children(): self.tree_keys.delete(item)
        try:
            keys = self.client.list_keys()
            key_values = []
            for k in keys:
                k_repr = f"0x{k:02X}"
                self.tree_keys.insert("", "end", values=(k_repr, "Hardware AES-256-CBC"))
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
        if not self.client.is_connected(): return
        existing = self.client.list_keys()
        next_id = 1
        for i in range(1, 16):
            if i not in existing:
                next_id = i
                break
        if self.client.generate_key(next_id):
            messagebox.showinfo("Success", f"Generated Hardware AES-256 Key 0x{next_id:02X} on card.")
            self.refresh_keys_list()

    def delete_key_on_card(self):
        sel = self.tree_keys.selection()
        if not sel: return
        k_str = self.tree_keys.item(sel[0])['values'][0]
        k_id = int(k_str, 16)
        if messagebox.askyesno("Confirm Delete", f"Delete Key {k_str}?"):
            self.client.delete_key(k_id)
            self.refresh_keys_list()

    # --------------------------------------------------------------------------
    # Tab 4: Local PC File Encryptor
    # --------------------------------------------------------------------------
    def setup_tab_local(self):
        frame = tk.Frame(self.tab_local, bg="#1a1a1a", padx=20, pady=20)
        frame.pack(fill="both", expand=True)

        tk.Label(frame, text="🔒 Direct On-PC Hardware AES-256 File Encryptor / Decryptor",
                 font=("Segoe UI", 12, "bold"), bg="#1a1a1a", fg="#90caf9").pack(anchor="w", pady=(0, 10))

        lbl_desc = tk.Label(frame, text="Encrypt and decrypt local files directly using the dongle's hardware AES CRYP accelerator without storing them on the SD card.",
                            font=("Segoe UI", 9), bg="#1a1a1a", fg="#aaaaaa")
        lbl_desc.pack(anchor="w", pady=(0, 15))

        key_frame = tk.Frame(frame, bg="#1a1a1a")
        key_frame.pack(fill="x", pady=5)
        tk.Label(key_frame, text="Target Key ID:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#e0e0e0").pack(side="left", padx=(0, 10))
        self.cb_local_key = ttk.Combobox(key_frame, width=15, state="readonly")
        self.cb_local_key.pack(side="left")

        btn_frame = tk.Frame(frame, bg="#1a1a1a")
        btn_frame.pack(fill="x", pady=15)

        tk.Button(btn_frame, text="🔒 Encrypt Local File As .enc", font=("Segoe UI", 10, "bold"),
                  bg="#1565c0", fg="#ffffff", relief="flat", padx=15, pady=8,
                  command=self.encrypt_local_file).pack(side="left", padx=(0, 10))

        tk.Button(btn_frame, text="🔓 Decrypt Local .enc File", font=("Segoe UI", 10, "bold"),
                  bg="#2e7d32", fg="#ffffff", relief="flat", padx=15, pady=8,
                  command=self.decrypt_local_file).pack(side="left", padx=10)

        tk.Button(btn_frame, text="Hash Local File (SHA-256)", font=("Segoe UI", 10, "bold"),
                  bg="#6a1b9a", fg="#ffffff", relief="flat", padx=15, pady=8,
                  command=self.do_hash_local_file).pack(side="left", padx=10)

        # Output / status card
        lbl_info = tk.Label(frame, text="Local Cryptographic Log & Output:", font=("Segoe UI", 9, "bold"),
                            bg="#1a1a1a", fg="#90caf9")
        lbl_info.pack(anchor="w", pady=(20, 5))

        self.txt_local_log = scrolledtext.ScrolledText(frame, height=10, bg="#222222", fg="#81c784",
                                                       font=("Consolas", 9), relief="flat")
        self.txt_local_log.pack(fill="both", expand=True)

    def log_local(self, msg):
        t_stamp = datetime.now().strftime("%H:%M:%S")
        self.txt_local_log.insert(tk.END, f"[{t_stamp}] {msg}\n")
        self.txt_local_log.see(tk.END)

    def encrypt_local_file(self):
        if not self.client.is_connected():
            messagebox.showwarning("Warning", "Dongle is not connected.")
            return

        key_id_str = self.cb_local_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID.")
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        src_path = filedialog.askopenfilename(title="Select Local File to Encrypt")
        if not src_path: return

        default_out = os.path.basename(src_path) + ".enc"
        out_path = filedialog.asksaveasfilename(title="Save Encrypted File As", initialfile=default_out)
        if not out_path: return

        try:
            with open(src_path, 'rb') as f:
                raw_data = f.read()

            self.log_local(f"Encrypting '{os.path.basename(src_path)}' ({len(raw_data)} bytes) with Hardware Key 0x{key_id:02X}...")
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
        if not self.client.is_connected():
            messagebox.showwarning("Warning", "Dongle is not connected.")
            return

        key_id_str = self.cb_local_key.get()
        if not key_id_str:
            messagebox.showwarning("Warning", "Please select a Key ID.")
            return
        key_id = int(key_id_str, 16) if '0x' in key_id_str.lower() else int(key_id_str)

        src_path = filedialog.askopenfilename(title="Select Encrypted .enc File to Decrypt",
                                              filetypes=[("Encrypted Vault", "*.enc"), ("All Files", "*.*")])
        if not src_path: return

        base_name = os.path.basename(src_path)
        default_out = base_name[:-4] if base_name.endswith('.enc') else base_name + ".dec"
        out_path = filedialog.asksaveasfilename(title="Save Decrypted Plaintext File As", initialfile=default_out)
        if not out_path: return

        try:
            with open(src_path, 'rb') as f:
                enc_data = f.read()

            self.log_local(f"Decrypting '{base_name}' ({len(enc_data)} bytes) with Hardware Key 0x{key_id:02X}...")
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
    # Tab 4: APDU Console
    # --------------------------------------------------------------------------
    def setup_tab_console(self):
        container = tk.Frame(self.tab_console, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        toolbar = tk.Frame(container, bg="#1a1a1a")
        toolbar.pack(fill="x", pady=(0, 5))

        tk.Label(toolbar, text="Hardware APDU Traffic & Diagnostic Audit Log:",
                 font=("Segoe UI", 9, "bold"), bg="#1a1a1a", fg="#90caf9").pack(side="left")

        tk.Button(toolbar, text="Clear Console", font=("Segoe UI", 8), bg="#444444", fg="#ffffff",
                  relief="flat", command=lambda: self.txt_console.delete("1.0", tk.END)).pack(side="right")

        self.txt_console = scrolledtext.ScrolledText(container, bg="#121212", fg="#00e676",
                                                     font=("Consolas", 9), relief="flat")
        self.txt_console.pack(fill="both", expand=True)

    # --------------------------------------------------------------------------
    # Tab 6: PKCS#11 CLI Console
    # --------------------------------------------------------------------------
    def setup_tab_pkcs11(self):
        container = tk.Frame(self.tab_pkcs11, bg="#0d1117")
        container.pack(fill="both", expand=True)
        self.pkcs11_widget = PKCS11ConsoleWidget(container, client=self.client, default_user="admin", default_pin="admin123")
        self.pkcs11_widget.pack(fill="both", expand=True)

    # --------------------------------------------------------------------------
    # Tab 3: FIDO2 / WebAuthn Server & Credential Manager
    # --------------------------------------------------------------------------
    def setup_tab_fido2(self):
        container = tk.Frame(self.tab_fido2, bg="#1a1a1a", padx=10, pady=10)
        container.pack(fill="both", expand=True)

        # Server Control Header
        hdr = tk.Frame(container, bg="#242424", padx=12, pady=8, relief="ridge", bd=1)
        hdr.pack(fill="x", pady=(0, 10))

        self.lbl_server_status = tk.Label(hdr, text="● Server: Checking...", font=("Segoe UI", 10, "bold"),
                                          bg="#242424", fg="#ffa726")
        self.lbl_server_status.pack(side="left", padx=5)

        self.btn_toggle_server = tk.Button(hdr, text="Stop Server", font=("Segoe UI", 9),
                                           bg="#424242", fg="#ffffff", relief="flat", padx=10, pady=4,
                                           command=self.toggle_fido2_server)
        self.btn_toggle_server.pack(side="right", padx=5)

        # Split Panes: Credentials on Left, Live Logs on Right
        panes = tk.PanedWindow(container, orient="horizontal", bg="#1a1a1a", sashwidth=4)
        panes.pack(fill="both", expand=True)

        # Left Pane: Registered FIDO2 Credentials
        left_frame = tk.Frame(panes, bg="#1e1e1e", padx=10, pady=10)
        panes.add(left_frame, minsize=420)

        tbl_hdr = tk.Frame(left_frame, bg="#1e1e1e")
        tbl_hdr.pack(fill="x", pady=(0, 6))

        tk.Label(tbl_hdr, text="Registered FIDO2 Credentials:", font=("Segoe UI", 10, "bold"),
                 bg="#1e1e1e", fg="#90caf9").pack(side="left")

        btn_fido_reg = tk.Button(tbl_hdr, text="➕ Provision for User", font=("Segoe UI", 8, "bold"),
                                 bg="#2e7d32", fg="#ffffff", relief="flat", padx=8, pady=3,
                                 command=self.provision_fido2_for_user)
        btn_fido_reg.pack(side="right", padx=3)

        btn_fido_del = tk.Button(tbl_hdr, text="🗑 Delete", font=("Segoe UI", 8),
                                 bg="#c62828", fg="#ffffff", relief="flat", padx=6, pady=3,
                                 command=self.delete_fido2_cred)
        btn_fido_del.pack(side="right", padx=3)

        btn_fido_ref = tk.Button(tbl_hdr, text="↻ Refresh", font=("Segoe UI", 8),
                                 bg="#37474f", fg="#ffffff", relief="flat", padx=6, pady=3,
                                 command=self.refresh_fido2_table)
        btn_fido_ref.pack(side="right", padx=3)

        tree_f_frame = tk.Frame(left_frame)
        tree_f_frame.pack(fill="both", expand=True)

        f_cols = ("username", "cred_id", "counter", "created_at")
        self.tree_fido = ttk.Treeview(tree_f_frame, columns=f_cols, show="headings", selectmode="browse")
        self.tree_fido.heading("username", text="Username")
        self.tree_fido.heading("cred_id", text="Credential ID")
        self.tree_fido.heading("counter", text="Sign Count")
        self.tree_fido.heading("created_at", text="Registered At")

        self.tree_fido.column("username", width=100)
        self.tree_fido.column("cred_id", width=170)
        self.tree_fido.column("counter", width=70, anchor="center")
        self.tree_fido.column("created_at", width=110, anchor="center")

        f_scroll = ttk.Scrollbar(tree_f_frame, orient="vertical", command=self.tree_fido.yview)
        self.tree_fido.configure(yscrollcommand=f_scroll.set)
        self.tree_fido.pack(side="left", fill="both", expand=True)
        f_scroll.pack(side="right", fill="y")

        # Right Pane: Server Live Logs
        right_frame = tk.Frame(panes, bg="#1e1e1e", padx=10, pady=10)
        panes.add(right_frame, minsize=320)

        tk.Label(right_frame, text="Server Authentication Audit Log:", font=("Segoe UI", 10, "bold"),
                 bg="#1e1e1e", fg="#81c784").pack(anchor="w", pady=(0, 6))

        self.txt_fido_log = scrolledtext.ScrolledText(right_frame, bg="#0a0a0a", fg="#81c784",
                                                     font=("Consolas", 9), relief="flat")
        self.txt_fido_log.pack(fill="both", expand=True)

        # Initial populate & periodic refresh
        self.refresh_fido2_table()
        self.after(1000, self.update_fido2_server_ui)

    def update_fido2_server_ui(self):
        running = fido2_server.is_server_running()
        if running:
            self.lbl_server_status.config(text="● FIDO2 Server: ONLINE (http://localhost:5000)", fg="#00e676")
            self.btn_toggle_server.config(text="Stop Server", bg="#b71c1c")
        else:
            self.lbl_server_status.config(text="● FIDO2 Server: OFFLINE", fg="#ef5350")
            self.btn_toggle_server.config(text="Start Server", bg="#2e7d32")

        # Refresh log text
        with fido2_server._global_store.lock:
            logs = list(fido2_server._global_store.logs)
        if hasattr(self, 'txt_fido_log'):
            self.txt_fido_log.delete("1.0", tk.END)
            self.txt_fido_log.insert(tk.END, "\n".join(logs) + "\n")
            self.txt_fido_log.see(tk.END)

        # Reschedule update every 3 seconds
        self.after(3000, self.update_fido2_server_ui)

    def open_fido2_browser(self):
        """
        Launches the default web browser pointing to the FIDO2 WebAuthn Server Portal (http://localhost:5000).
        Automatically starts the background server thread if it is not already running.
        """
        if not fido2_server.is_server_running():
            ok, msg = fido2_server.start_server_thread()
            if not ok:
                messagebox.showerror("Server Error", f"Could not start background FIDO2 server:\n{msg}", parent=self)
                return
            self.update_fido2_server_ui()
        webbrowser.open("http://localhost:5000")
        self.lbl_footer.config(text="Opened FIDO2 WebAuthn Portal in default browser (http://localhost:5000)")

    def open_iitb_browser(self):
        """
        Launches the default web browser pointing to the IIT Bombay Secure Portal (http://localhost:5050).
        Automatically starts the background portal server if it is not already running.
        """
        try:
            import secure_iitb_portal
            if not secure_iitb_portal.is_iitb_server_running():
                secure_iitb_portal.start_iitb_server(5050)
        except Exception:
            pass
        webbrowser.open("http://localhost:5050")
        self.lbl_footer.config(text="Opened IIT Bombay Secure Portal in default browser (http://localhost:5050)")

    def toggle_fido2_server(self):
        if fido2_server.is_server_running():
            fido2_server.stop_server_thread()
        else:
            fido2_server.start_server_thread()
        self.update_fido2_server_ui()

    def refresh_fido2_table(self):
        if not hasattr(self, 'tree_fido'):
            return
        for item in self.tree_fido.get_children():
            self.tree_fido.delete(item)
        creds = fido2_server._global_store.get_all_credentials()
        for c in creds:
            cid_short = c["cred_id"][:22] + "..." if len(c["cred_id"]) > 22 else c["cred_id"]
            self.tree_fido.insert("", "end", values=(
                c["username"], cid_short, c["sign_count"], c["created_at"]
            ))

    def provision_fido2_for_user(self):
        if not self.client.is_connected():
            messagebox.showwarning("Connection", "Please connect the STM32 Security Dongle first.", parent=self)
            return

        # Prompt for username or pick from card users
        card_users = self.client.list_users()
        user_names = [u.user_name for u in card_users if u.user_id > 1]
        un = ""
        sel = self.tree_users.selection()
        if sel:
            un = self.tree_users.item(sel[0])['values'][1]
        elif user_names:
            un = user_names[0]
        else:
            un = "user"

        dialog = tk.Toplevel(self)
        dialog.title("Provision FIDO2 Security Key")
        dialog.geometry("460x250")
        dialog.configure(bg="#222222")
        dialog.transient(self)
        dialog.grab_set()

        tk.Label(dialog, text="Select or Enter Username for FIDO2 Provisioning:",
                 font=("Segoe UI", 9, "bold"), bg="#222222", fg="#90caf9").pack(pady=(12, 4), padx=15, anchor="w")

        entry_un = ttk.Combobox(dialog, values=user_names)
        entry_un.set(un)
        entry_un.pack(fill="x", padx=15, pady=4)

        # Action banner informing user to press Blue Button B1
        hint_box = tk.Frame(dialog, bg="#2d2812", padx=10, pady=8, highlightbackground="#fbc02d", highlightthickness=1)
        hint_box.pack(fill="x", padx=15, pady=8)

        lbl_prompt = tk.Label(
            hint_box,
            text="👉 ACTION REQUIRED: During registration, the Yellow LED on the dongle\nwill blink rapidly. Press the BLUE PUSH BUTTON (B1) on the board to confirm!",
            font=("Segoe UI", 9, "bold"),
            bg="#2d2812",
            fg="#ffd54f",
            justify="left"
        )
        lbl_prompt.pack(fill="x", expand=True)

        def do_prov():
            target_u = entry_un.get().strip()
            if not target_u:
                return
            lbl_prompt.config(
                text="⏳ Awaiting touch: Yellow LED is blinking!\n👉 PRESS THE BLUE BUTTON (B1) ON THE BOARD NOW...",
                fg="#00e676"
            )
            dialog.update_idletasks()
            self.lbl_footer.config(text=f"Provisioning FIDO2 security key for '{target_u}' on Interface 1...")
            self.update_idletasks()

            def prompt_cb():
                self.after(0, lambda: lbl_prompt.config(
                    text="👉 PRESS BLUE BUTTON (B1) ON THE BOARD NOW! (Yellow LED Blinking)",
                    fg="#ff1744"
                ))

            ok, res = self.client.register_fido2_credential(
                target_u, f"{target_u} Key", "http://localhost:5000", prompt_callback=prompt_cb
            )
            dialog.destroy()
            if ok:
                messagebox.showinfo("Success", f"FIDO2 WebAuthn credential provisioned on dongle for user '{target_u}'!\nCredential ID: {res[:24]}...", parent=self)
                self.refresh_fido2_table()
                self.lbl_footer.config(text=f"FIDO2 credential registered for '{target_u}'.")
            else:
                self.lbl_footer.config(text=f"FIDO2 notice: {res}")
                messagebox.showwarning("FIDO2 Provisioning Notice", f"Direct interface notice:\n{res}", parent=self)

        btn_box = tk.Frame(dialog, bg="#222222")
        btn_box.pack(fill="x", padx=15, pady=(8, 0))
        tk.Button(btn_box, text="Provision on Dongle", font=("Segoe UI", 9, "bold"), bg="#2e7d32", fg="#fff",
                  relief="flat", padx=10, pady=4, command=do_prov).pack(side="right", padx=5)
        tk.Button(btn_box, text="Cancel", font=("Segoe UI", 9), bg="#424242", fg="#fff",
                  relief="flat", padx=8, pady=4, command=dialog.destroy).pack(side="right")

    def delete_fido2_cred(self):
        sel = self.tree_fido.selection()
        if not sel:
            messagebox.showinfo("Select Credential", "Please select a credential to delete.", parent=self)
            return
        vals = self.tree_fido.item(sel[0])['values']
        username = vals[0]
        cid_display = str(vals[1])

        # Find full credential ID from store
        full_cid = ""
        for c in fido2_server._global_store.get_all_credentials():
            if c.get("username") == username:
                prefix = cid_display.replace("...", "").strip()
                if prefix and prefix in c.get("cred_id", ""):
                    full_cid = c.get("cred_id", "")
                    break

        if messagebox.askyesno("Confirm Delete", f"Permanently delete FIDO2 credential for '{username}' from both the STM32 dongle and local server?", parent=self):
            # 1. Delete from physical STM32 Dongle
            if self.client and self.client.is_connected():
                if full_cid:
                    self.client.delete_dongle_fido_credential(cred_id_hex=full_cid)
                self.client.delete_dongle_fido_credential(username=username)

            # 2. Delete from local server store
            fido2_server._global_store.delete_credential(username, cred_id=full_cid if full_cid else None)
            self.refresh_fido2_table()
            self.lbl_footer.config(text=f"Deleted FIDO2 credential for '{username}' from dongle & server.")
            messagebox.showinfo("Deleted", f"FIDO2 credential for '{username}' was permanently deleted from the hardware dongle and local server.", parent=self)

    def on_close(self):
        fido2_server.stop_server_thread()
        self.destroy()

    # --------------------------------------------------------------------------
    # Hotplug Auto-Detection Thread & Handlers
    # --------------------------------------------------------------------------
    def hotplug_monitor_loop(self):
        """
        Background loop detecting when STM32 Smart Card or USB Dongle is inserted or removed.
        """
        while self.is_monitoring:
            connected = False

            # Test active connection first to detect physical unplugging immediately
            if self.client.is_connected():
                if self.client.test_connection():
                    connected = True
                else:
                    connected = False

            if not connected:
                # Try connecting via verified smart card (checks PIV SELECT APDU)
                if HAS_PYSCARD:
                    try:
                        r_list = readers()
                        if r_list and self.client.connect():
                            connected = True
                    except Exception:
                        pass

            if connected and not self.last_connected_state:
                # Device was just inserted!
                self.last_connected_state = True
                self.after(0, self.on_dongle_inserted)
            elif not connected and self.last_connected_state:
                # Device was removed!
                self.last_connected_state = False
                self.after(0, self.on_dongle_removed)

            time.sleep(1.0)

    def on_dongle_inserted(self):
        """Triggered immediately when STM32 dongle insertion is detected."""
        self.lbl_hw_status.config(text="● Dongle Detected!", fg="#00e676")
        self.lbl_footer.config(text="STM32 Dongle Inserted. Establishing connection...")

        # Connect & verify
        if not self.client.is_connected() or not self.client.test_connection():
            self.client.connect()

        if self.client.is_connected() and self.client.test_connection():
            self.client.set_target_user_id(1)
            self.lbl_hw_status.config(text="● Connected", fg="#00e676")
            try:
                fido2_server.sync_credentials_from_dongle(self.client)
            except Exception:
                pass
            if hasattr(self, 'pkcs11_widget'):
                self.pkcs11_widget.set_client(self.client)
            # Automatically show Admin Login Pop-up
            self.show_admin_login_popup()
        else:
            self.on_dongle_removed()

    def on_dongle_removed(self):
        self.client.disconnect()
        self.client.set_target_user_id(1)
        self.is_admin_authenticated = False
        self.lbl_hw_status.config(text="● Disconnected", fg="#ef5350")
        self.lbl_admin_badge.config(text="🔒 Admin: Locked", fg="#ef5350")
        self.lbl_footer.config(text="Dongle removed. Waiting for device insertion...")

        # Clear active tables
        for item in self.tree_users.get_children():
            self.tree_users.delete(item)
        for item in self.tree_sd.get_children():
            self.tree_sd.delete(item)
        for item in self.tree_keys.get_children():
            self.tree_keys.delete(item)

    def manual_detect_dongle(self):
        self.lbl_hw_status.config(text="● Scanning...", fg="#ffa726")
        self.update_idletasks()

        self.client.disconnect()
        ok = self.client.connect()
        if ok and self.client.test_connection():
            self.last_connected_state = True
            self.on_dongle_inserted()
        else:
            self.last_connected_state = False
            self.on_dongle_removed()
            messagebox.showwarning(
                "Dongle Not Detected",
                "STM32 Crypto Dongle was not detected!\n\nPlease make sure the dongle is firmly plugged into the PC via User USB (CN13) and try again.",
                parent=self
            )

    def show_admin_login_popup(self):
        # First: verify whether dongle is connected and responsive
        if not self.client.is_connected() or not self.client.test_connection():
            self.client.connect()
            if not self.client.is_connected() or not self.client.test_connection():
                self.on_dongle_removed()
                messagebox.showerror(
                    "Dongle Not Connected",
                    "STM32 Crypto Dongle is not connected!\n\nPlease insert the security dongle into the USB port before logging in.",
                    parent=self
                )
                return

        AdminLoginModal(self, on_login_success=self.on_admin_logged_in, client=self.client)

    def on_admin_logged_in(self):
        self.client.set_target_user_id(1)
        self.is_admin_authenticated = True
        self.lbl_admin_badge.config(text="🔓 Admin: Authenticated", fg="#00e676")
        if hasattr(self, 'pkcs11_widget'):
            self.pkcs11_widget.set_defaults("admin", "admin123")
        try:
            fido2_server.sync_credentials_from_dongle(self.client)
            if hasattr(self, 'refresh_fido2_table'):
                self.refresh_fido2_table()
        except Exception:
            pass
        self.refresh_users_list()
        self.refresh_sd_files()
        self.refresh_keys_list()


if __name__ == '__main__':
    app = AdminManagerApp()
    app.mainloop()
