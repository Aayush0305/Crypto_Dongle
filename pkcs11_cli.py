"""
pkcs11_cli.py
-------------
Interactive PKCS#11 Command Line (CLI) Engine & Terminal Widget.
Provides an authentic terminal-like shell in both Admin and Client managers
to execute PKCS#11 operations (info, list-users, list-keys, gen-key, sign,
verify, encrypt, decrypt) just like pkcs11_tool.py.
"""

import os
import sys
import time
import shlex
import argparse
import threading
from io import StringIO
from datetime import datetime

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox

from piv_pkcs11_client import STM32PivClient, PKCS11TokenSession, SW_OK


class PKCS11CliEngine:
    """
    Command dispatcher executing PKCS#11 operations against an STM32PivClient.
    """
    def __init__(self, client: STM32PivClient = None, default_user: str = "", default_pin: str = ""):
        self.client = client
        self.default_user = default_user
        self.default_pin = default_pin
        self.session = None

    def set_defaults(self, user: str, pin: str):
        self.default_user = user
        self.default_pin = pin

    def set_client(self, client: STM32PivClient):
        self.client = client

    def _ensure_session(self):
        if not self.client:
            self.client = STM32PivClient(mode='auto', verbose=False)
        if not self.client.is_connected():
            if not self.client.connect():
                raise RuntimeError("Could not connect to STM32 Smart Card / Dongle (PC/SC or USB CDC).")
        if not self.session:
            self.session = PKCS11TokenSession(self.client)
            self.session.C_Initialize()
            self.session.C_OpenSession(0)
        return self.session

    def _auth(self, username, pin):
        sess = self._ensure_session()
        u = username or self.default_user or ""
        p = pin or self.default_pin or ""

        if not p:
            raise ValueError(f"PIN / Password required for user '{u or 'Admin'}'. Provide -p <pin> or log in first.")

        rv = sess.C_Login(p, username=u)
        if rv != 0:
            raise RuntimeError(f"Authentication failed for user '{u or 'Admin'}' (Invalid password or account blocked).")

    def execute(self, cmd_line: str) -> str:
        """
        Parses and executes a command string. Returns output string.
        """
        line = cmd_line.strip()
        if not line:
            return ""

        try:
            tokens = shlex.split(line)
        except Exception as e:
            return f"[ERROR] Command parsing error: {e}"

        cmd = tokens[0].lower()
        args = tokens[1:]

        if cmd in ("help", "?"):
            return self._help()
        elif cmd == "clear":
            return "__CLEAR__"
        elif cmd == "info":
            return self._cmd_info(args)
        elif cmd in ("list-users", "users"):
            return self._cmd_list_users(args)
        elif cmd in ("list-keys", "keys"):
            return self._cmd_list_keys(args)
        elif cmd in ("gen-key", "keygen"):
            return self._cmd_gen_key(args)
        elif cmd == "sign":
            return self._cmd_sign(args)
        elif cmd == "verify":
            return self._cmd_verify(args)
        elif cmd in ("encrypt", "enc"):
            return self._cmd_encrypt(args)
        elif cmd in ("decrypt", "dec"):
            return self._cmd_decrypt(args)
        else:
            return f"[ERROR] Unknown command '{cmd}'. Type 'help' for a list of available PKCS#11 commands."

    def _help(self) -> str:
        return (
            "=======================================================================\n"
            "                STM32H753 PKCS#11 COMMAND REFERENCE                   \n"
            "=======================================================================\n"
            "Available Commands:\n\n"
            "  info                                    Query PKCS#11 Token & PIV Applet info\n"
            "  list-users                              List all authorized card users\n"
            "  list-keys [-u USER] [-p PIN]            List private AES keys for user\n"
            "  gen-key -k ID [-u USER] [-p PIN]        Generate new 256-bit AES key on card\n"
            "  sign -d TEXT [-u USER] [-p PIN]         Compute ECDSA P-256 digital signature\n"
            "       [--in-file PATH] [--out-file PATH]\n"
            "  verify -d TEXT -s HEX [-u USER] [-p]   Verify ECDSA digital signature\n"
            "       [--in-file PATH] [--sig-file PATH]\n"
            "  encrypt -k ID -d TEXT [-u USER] [-p]   Hardware AES-256 encryption\n"
            "       [--in-file PATH] [--out-file PATH]\n"
            "  decrypt -k ID -d HEX [-u USER] [-p]    Hardware AES-256 decryption\n"
            "       [--in-file PATH] [--out-file PATH]\n"
            "  clear                                   Clear terminal output screen\n"
            "  help                                    Display this command reference\n\n"
            "Note: If -u or -p are omitted, active session credentials will be used.\n"
            "======================================================================="
        )

    def _cmd_info(self, args) -> str:
        sess = self._ensure_session()
        slots = sess.C_GetSlotList()
        info = sess.C_GetTokenInfo(slots[0])

        out = [
            "=======================================================================",
            "                 STM32H753 PKCS#11 TOKEN INFORMATION                  ",
            "=======================================================================",
            f"  Token Label:          {info['label']}",
            f"  Manufacturer:         {info['manufacturerID']}",
            f"  Hardware Model:       {info['model']}",
            f"  Serial Number:        {info['serialNumber']}",
            f"  Token Flags:          0x{info['flags']:08X}",
            f"  Active Connection:    {(self.client.active_mode or 'UNKNOWN').upper()}"
        ]

        ok, prop = self.client.select_piv_aid()
        if ok:
            out.append(f"  PIV Applet AID:       SELECT OK (TLV: {prop.hex(' ').upper()})")
        sw, chuid = self.client.piv_get_data(0x5FC102)
        if sw == SW_OK:
            out.append(f"  PIV CHUID Object:     {len(chuid)} bytes retrieved (0x5FC102)")
        out.append("=======================================================================")
        return "\n".join(out)

    def _cmd_list_users(self, args) -> str:
        self._ensure_session()
        users = self.client.list_users()
        out = [
            "=======================================================================",
            "                      AUTHORIZED SMART CARD USERS                      ",
            "======================================================================="
        ]
        if not users:
            out.append("  No users found on card.")
        for u in users:
            status = "[ACTIVE]" if u.is_valid_now() else "[EXPIRED]"
            out.append(f"  User #{u.user_id:<2} | {u.user_name:<16} | {u.role:<14} | {status}")
            out.append(f"           Designation: {u.designation}")
            out.append(f"           Office:      {u.office}")
            out.append(f"           Validity:    {u.validity_from} to {u.validity_to}")
            out.append("  " + "-" * 67)
        out.append("=======================================================================")
        return "\n".join(out)

    def _cmd_list_keys(self, args) -> str:
        parser = argparse.ArgumentParser(prog="list-keys")
        parser.add_argument("-u", "--user", default=self.default_user)
        parser.add_argument("-p", "--pin", default=self.default_pin)
        parsed = parser.parse_args(args)

        self._auth(parsed.user, parsed.pin)
        keys = self.client.list_keys()
        u_name = parsed.user or "Admin"
        out = [
            f"Private Cryptographic Keys for User '{u_name}':"
        ]
        if not keys:
            out.append("  No keys found in user vault.")
        for k in keys:
            out.append(f"  • Key #{k:02d} (0x{k:02X}): AES-256 Hardware Key")
        return "\n".join(out)

    def _cmd_gen_key(self, args) -> str:
        parser = argparse.ArgumentParser(prog="gen-key")
        parser.add_argument("-k", "--key-id", type=int, required=True, help="Key ID (1..15)")
        parser.add_argument("-u", "--user", default=self.default_user)
        parser.add_argument("-p", "--pin", default=self.default_pin)
        parsed = parser.parse_args(args)

        self._auth(parsed.user, parsed.pin)
        ok = self.client.generate_key(parsed.key_id)
        u_name = parsed.user or "Admin"
        if ok:
            return f"[PASS] Generated 256-bit AES Hardware Key #{parsed.key_id} for user '{u_name}'."
        else:
            return f"[FAIL] Could not generate key #{parsed.key_id} for user '{u_name}'."

    def _cmd_sign(self, args) -> str:
        parser = argparse.ArgumentParser(prog="sign")
        parser.add_argument("-d", "--data", default=None)
        parser.add_argument("--in-file", default=None)
        parser.add_argument("--out-file", default=None)
        parser.add_argument("-u", "--user", default=self.default_user)
        parser.add_argument("-p", "--pin", default=self.default_pin)
        parsed = parser.parse_args(args)

        self._auth(parsed.user, parsed.pin)
        sess = self._ensure_session()

        if parsed.in_file:
            if not os.path.exists(parsed.in_file):
                return f"[ERROR] Input file not found: {parsed.in_file}"
            with open(parsed.in_file, "rb") as f:
                data = f.read()
        elif parsed.data:
            data = parsed.data.encode("utf-8")
        else:
            return "[ERROR] Please specify data to sign (-d 'text' or --in-file path)."

        sig = sess.C_Sign(data)
        sig_hex = sig.hex()

        if parsed.out_file:
            with open(parsed.out_file, "wb") as f:
                f.write(sig)
            return f"[PASS] Signature written to '{parsed.out_file}' ({len(sig)} bytes)."
        else:
            return (
                f"[PASS] PKCS#11 C_Sign Succeeded (User: {parsed.user or 'Admin'})\n"
                f"  Payload Size: {len(data)} bytes\n"
                f"  Signature:    {sig_hex}\n"
                f"  Hex Format:   {sig.hex(' ').upper()}"
            )

    def _cmd_verify(self, args) -> str:
        parser = argparse.ArgumentParser(prog="verify")
        parser.add_argument("-d", "--data", default=None)
        parser.add_argument("-s", "--sig", default=None)
        parser.add_argument("--in-file", default=None)
        parser.add_argument("--sig-file", default=None)
        parser.add_argument("-u", "--user", default=self.default_user)
        parser.add_argument("-p", "--pin", default=self.default_pin)
        parsed = parser.parse_args(args)

        self._auth(parsed.user, parsed.pin)
        sess = self._ensure_session()

        if parsed.in_file:
            if not os.path.exists(parsed.in_file):
                return f"[ERROR] Input file not found: {parsed.in_file}"
            with open(parsed.in_file, "rb") as f:
                data = f.read()
        elif parsed.data:
            data = parsed.data.encode("utf-8")
        else:
            return "[ERROR] Please specify data to verify (-d 'text' or --in-file path)."

        if parsed.sig_file:
            if not os.path.exists(parsed.sig_file):
                return f"[ERROR] Signature file not found: {parsed.sig_file}"
            with open(parsed.sig_file, "rb") as f:
                sig_bytes = f.read()
        elif parsed.sig:
            sig_bytes = bytes.fromhex(parsed.sig.strip())
        else:
            return "[ERROR] Please specify signature to verify (-s <hex> or --sig-file path)."

        valid = sess.C_Verify(data, sig_bytes)
        if valid:
            return (
                "=======================================================================\n"
                "  [VALID] Cryptographic Signature Verified Successfully!              \n"
                "=======================================================================\n"
                f"  Signer:       {parsed.user or 'Admin'}\n"
                f"  Payload Size: {len(data)} bytes\n"
                f"  Signature:    {sig_bytes.hex()}"
            )
        else:
            return (
                "=======================================================================\n"
                "  [FAILED] Signature Verification Failed — Invalid Signature!          \n"
                "======================================================================="
            )

    def _cmd_encrypt(self, args) -> str:
        parser = argparse.ArgumentParser(prog="encrypt")
        parser.add_argument("-k", "--key-id", type=int, default=1)
        parser.add_argument("-d", "--data", default=None)
        parser.add_argument("--in-file", default=None)
        parser.add_argument("--out-file", default=None)
        parser.add_argument("-u", "--user", default=self.default_user)
        parser.add_argument("-p", "--pin", default=self.default_pin)
        parsed = parser.parse_args(args)

        self._auth(parsed.user, parsed.pin)
        sess = self._ensure_session()

        if parsed.in_file:
            if not os.path.exists(parsed.in_file):
                return f"[ERROR] Input file not found: {parsed.in_file}"
            with open(parsed.in_file, "rb") as f:
                data = f.read()
        elif parsed.data:
            data = parsed.data.encode("utf-8")
        else:
            return "[ERROR] Please specify data to encrypt (-d 'text' or --in-file path)."

        ct = sess.C_Encrypt(parsed.key_id, data)

        if parsed.out_file:
            with open(parsed.out_file, "wb") as f:
                f.write(ct)
            return f"[PASS] Ciphertext written to '{parsed.out_file}' ({len(ct)} bytes)."
        else:
            return (
                f"[PASS] Hardware AES-256 Encryption Succeeded (Key #{parsed.key_id})\n"
                f"  Plaintext:    {len(data)} bytes\n"
                f"  Ciphertext:   {ct.hex()}"
            )

    def _cmd_decrypt(self, args) -> str:
        parser = argparse.ArgumentParser(prog="decrypt")
        parser.add_argument("-k", "--key-id", type=int, default=1)
        parser.add_argument("-d", "--data", default=None)
        parser.add_argument("--in-file", default=None)
        parser.add_argument("--out-file", default=None)
        parser.add_argument("-u", "--user", default=self.default_user)
        parser.add_argument("-p", "--pin", default=self.default_pin)
        parsed = parser.parse_args(args)

        self._auth(parsed.user, parsed.pin)
        sess = self._ensure_session()

        if parsed.in_file:
            if not os.path.exists(parsed.in_file):
                return f"[ERROR] Input file not found: {parsed.in_file}"
            with open(parsed.in_file, "rb") as f:
                ct = f.read()
        elif parsed.data:
            ct = bytes.fromhex(parsed.data.strip())
        else:
            return "[ERROR] Please specify ciphertext to decrypt (-d <hex> or --in-file path)."

        pt = sess.C_Decrypt(parsed.key_id, ct)

        if parsed.out_file:
            with open(parsed.out_file, "wb") as f:
                f.write(pt)
            return f"[PASS] Decrypted data written to '{parsed.out_file}' ({len(pt)} bytes)."
        else:
            try:
                text_val = pt.decode("utf-8")
                return (
                    f"[PASS] Hardware AES-256 Decryption Succeeded (Key #{parsed.key_id})\n"
                    f"  Plaintext (UTF-8): {text_val}\n"
                    f"  Plaintext (Hex):   {pt.hex()}"
                )
            except Exception:
                return (
                    f"[PASS] Hardware AES-256 Decryption Succeeded (Key #{parsed.key_id})\n"
                    f"  Plaintext (Hex):   {pt.hex()}"
                )


class PKCS11ConsoleWidget(tk.Frame):
    """
    Reusable Monospace Command-Line Terminal Frame for executing PKCS#11 commands.
    """
    def __init__(self, parent, client: STM32PivClient = None, default_user: str = "", default_pin: str = ""):
        super().__init__(parent, bg="#0d1117")
        self.engine = PKCS11CliEngine(client=client, default_user=default_user, default_pin=default_pin)
        self.history = []
        self.history_index = 0

        self.setup_ui()
        self.print_welcome_banner()

    def set_client(self, client: STM32PivClient):
        self.engine.set_client(client)

    def set_defaults(self, user: str, pin: str):
        self.engine.set_defaults(user, pin)
        if hasattr(self, 'lbl_user_badge'):
            u_disp = user if user else "Admin"
            self.lbl_user_badge.config(text=f"Active Context: {u_disp}")

    def setup_ui(self):
        # 1. Top Toolbar with Quick Commands
        toolbar = tk.Frame(self, bg="#161b22", padx=10, pady=6)
        toolbar.pack(fill="x")

        tk.Label(toolbar, text="⌨ PKCS#11 CLI Shell", font=("Segoe UI", 10, "bold"),
                 bg="#161b22", fg="#58a6ff").pack(side="left", padx=(0, 10))

        self.lbl_user_badge = tk.Label(toolbar, text="Active Context: Ready", font=("Segoe UI", 8, "bold"),
                                       bg="#21262d", fg="#8b949e", padx=6, pady=2)
        self.lbl_user_badge.pack(side="left", padx=5)

        # Quick preset buttons
        presets = [
            ("info", "info"),
            ("list-users", "list-users"),
            ("list-keys", "list-keys"),
            ("sign 'demo'", "sign -d 'Approved Transaction #9842'"),
            ("encrypt", "encrypt -k 1 -d 'Secret Document Payload'"),
            ("decrypt", "decrypt -k 1 -d "),
            ("help", "help"),
            ("clear", "clear")
        ]

        for label, cmd in presets:
            b = tk.Button(toolbar, text=label, font=("Consolas", 8), bg="#21262d", fg="#c9d1d9",
                          relief="flat", padx=6, pady=2,
                          command=lambda c=cmd: self.set_and_run(c) if c in ("info", "list-users", "list-keys", "help", "clear") else self.set_input(c))
            b.pack(side="left", padx=2)

        # 2. GUI File Cryptography Control Bar (User Friendly File Actions)
        gui_bar = tk.Frame(self, bg="#1c2128", padx=10, pady=8)
        gui_bar.pack(fill="x")

        tk.Label(gui_bar, text="📁 File Operations:", font=("Segoe UI", 9, "bold"),
                 bg="#1c2128", fg="#79c0ff").pack(side="left", padx=(0, 8))

        btn_gui_sign = tk.Button(gui_bar, text="✍️ Sign File (ECDSA)", font=("Segoe UI", 9, "bold"),
                                 bg="#1f6feb", fg="#ffffff", relief="flat", padx=10, pady=4,
                                 command=self.gui_sign_file)
        btn_gui_sign.pack(side="left", padx=3)

        btn_gui_verify = tk.Button(gui_bar, text="🔍 Verify Signature", font=("Segoe UI", 9, "bold"),
                                   bg="#238636", fg="#ffffff", relief="flat", padx=10, pady=4,
                                   command=self.gui_verify_file)
        btn_gui_verify.pack(side="left", padx=3)

        # 3. Main Terminal Output Window
        self.txt_term = scrolledtext.ScrolledText(
            self, bg="#0d1117", fg="#c9d1d9",
            font=("Consolas", 9), relief="flat", insertbackground="#58a6ff",
            selectbackground="#1f6feb", padx=10, pady=10
        )
        self.txt_term.pack(fill="both", expand=True, padx=2, pady=2)

        # Configure color tags
        self.txt_term.tag_configure("banner", foreground="#a371f7", font=("Consolas", 9, "bold"))
        self.txt_term.tag_configure("prompt", foreground="#58a6ff", font=("Consolas", 9, "bold"))
        self.txt_term.tag_configure("cmd", foreground="#ffd54f", font=("Consolas", 9, "bold"))
        self.txt_term.tag_configure("success", foreground="#3fb950")
        self.txt_term.tag_configure("error", foreground="#f85149", font=("Consolas", 9, "bold"))
        self.txt_term.tag_configure("info", foreground="#79c0ff")

        # 3. Bottom Command Line Entry
        input_bar = tk.Frame(self, bg="#161b22", padx=10, pady=6)
        input_bar.pack(fill="x", side="bottom")

        self.lbl_prompt = tk.Label(input_bar, text="PKCS11> ", font=("Consolas", 10, "bold"),
                                   bg="#161b22", fg="#58a6ff")
        self.lbl_prompt.pack(side="left")

        self.entry_cmd = tk.Entry(input_bar, bg="#0d1117", fg="#ffffff",
                                  insertbackground="#ffffff", font=("Consolas", 10), relief="flat")
        self.entry_cmd.pack(side="left", fill="x", expand=True, padx=6)
        self.entry_cmd.bind("<Return>", lambda e: self.on_execute())
        self.entry_cmd.bind("<Up>", self.on_history_up)
        self.entry_cmd.bind("<Down>", self.on_history_down)

        btn_run = tk.Button(input_bar, text="▶ Execute", font=("Segoe UI", 9, "bold"),
                            bg="#238636", fg="#ffffff", relief="flat", padx=12, pady=3,
                            command=self.on_execute)
        btn_run.pack(side="right", padx=(5, 0))

    def print_welcome_banner(self):
        banner = (
            "╔═══════════════════════════════════════════════════════════════════════╗\n"
            "║             STM32H753 PKCS#11 HARDWARE COMMAND SHELL                  ║\n"
            "║      Direct Cryptographic Execution Console (NIST SP 800-73)          ║\n"
            "╚═══════════════════════════════════════════════════════════════════════╝\n"
            "Type 'help' for full command documentation, or click buttons above.\n"
            "Active session user & PIN are automatically supplied if omitted.\n\n"
        )
        self.txt_term.insert(tk.END, banner, "banner")
        self.txt_term.see(tk.END)

    def set_input(self, text: str):
        self.entry_cmd.delete(0, tk.END)
        self.entry_cmd.insert(0, text)
        self.entry_cmd.focus_set()

    def set_and_run(self, cmd: str):
        self.set_input(cmd)
        self.on_execute()

    def on_history_up(self, event):
        if not self.history:
            return "break"
        if self.history_index > 0:
            self.history_index -= 1
            self.entry_cmd.delete(0, tk.END)
            self.entry_cmd.insert(0, self.history[self.history_index])
        return "break"

    def on_history_down(self, event):
        if not self.history:
            return "break"
        if self.history_index < len(self.history) - 1:
            self.history_index += 1
            self.entry_cmd.delete(0, tk.END)
            self.entry_cmd.insert(0, self.history[self.history_index])
        else:
            self.history_index = len(self.history)
            self.entry_cmd.delete(0, tk.END)
        return "break"

    def on_execute(self):
        cmd = self.entry_cmd.get().strip()
        if not cmd:
            return

        self.history.append(cmd)
        self.history_index = len(self.history)
        self.entry_cmd.delete(0, tk.END)

        if cmd.lower() == "clear":
            self.txt_term.delete("1.0", tk.END)
            return

        # Print command to terminal
        ts = datetime.now().strftime("%H:%M:%S")
        self.txt_term.insert(tk.END, f"\n[{ts}] PKCS11> ", "prompt")
        self.txt_term.insert(tk.END, f"{cmd}\n", "cmd")
        self.txt_term.see(tk.END)

        # Run command in background thread
        threading.Thread(target=self._run_thread, args=(cmd,), daemon=True).start()

    def _run_thread(self, cmd: str):
        try:
            res = self.engine.execute(cmd)
            self.after(0, lambda: self._handle_result(res))
        except Exception as e:
            self.after(0, lambda: self._handle_result(f"[ERROR] Execution failed: {e}"))

    def _handle_result(self, res: str):
        if res == "__CLEAR__":
            self.txt_term.delete("1.0", tk.END)
            return

        tag = "info"
        if "[PASS]" in res or "[VALID]" in res:
            tag = "success"
        elif "[ERROR]" in res or "[FAIL]" in res or "[FAILED]" in res:
            tag = "error"

        self.txt_term.insert(tk.END, f"{res}\n", tag)
        self.txt_term.see(tk.END)

    def gui_sign_file(self):
        in_file = filedialog.askopenfilename(
            title="✍️ Select File to Compute Hardware Signature (ECDSA P-256)",
            filetypes=[("All Files", "*.*")]
        )
        if not in_file:
            return

        out_sig = filedialog.asksaveasfilename(
            title="Save Output Signature File",
            defaultextension=".sig",
            initialfile=os.path.basename(in_file) + ".sig",
            filetypes=[("Signature Files (*.sig)", "*.sig"), ("All Files", "*.*")]
        )

        if out_sig:
            cmd = f'sign --in-file "{in_file}" --out-file "{out_sig}"'
        else:
            cmd = f'sign --in-file "{in_file}"'
        self.set_and_run(cmd)

    def gui_verify_file(self):
        in_file = filedialog.askopenfilename(
            title="🔍 Step 1: Select Original File to Verify",
            filetypes=[("All Files", "*.*")]
        )
        if not in_file:
            return

        sig_file = filedialog.askopenfilename(
            title="🔍 Step 2: Select Digital Signature File (.sig)",
            filetypes=[("Signature Files (*.sig)", "*.sig"), ("All Files", "*.*")]
        )
        if not sig_file:
            return

        cmd = f'verify --in-file "{in_file}" --sig-file "{sig_file}"'
        self.set_and_run(cmd)

    def gui_encrypt_file(self):
        in_file = filedialog.askopenfilename(
            title="🔒 Select File for Hardware AES-256 Encryption",
            filetypes=[("All Files", "*.*")]
        )
        if not in_file:
            return

        out_file = filedialog.asksaveasfilename(
            title="Save Hardware Encrypted File",
            defaultextension=".enc",
            initialfile=os.path.basename(in_file) + ".enc",
            filetypes=[("Encrypted Vault Files (*.enc)", "*.enc"), ("All Files", "*.*")]
        )
        if not out_file:
            return

        cmd = f'encrypt -k 1 --in-file "{in_file}" --out-file "{out_file}"'
        self.set_and_run(cmd)

    def gui_decrypt_file(self):
        in_file = filedialog.askopenfilename(
            title="🔓 Select Encrypted File to Hardware Decrypt",
            filetypes=[("Encrypted Vault Files (*.enc)", "*.enc"), ("All Files", "*.*")]
        )
        if not in_file:
            return

        out_file = filedialog.asksaveasfilename(
            title="Save Decrypted File",
            initialfile=os.path.basename(in_file).replace(".enc", ""),
            filetypes=[("All Files", "*.*")]
        )
        if not out_file:
            return

        cmd = f'decrypt -k 1 --in-file "{in_file}" --out-file "{out_file}"'
        self.set_and_run(cmd)
