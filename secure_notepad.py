"""
secure_notepad.py
-----------------
Minimal Hardware-Bound Notepad Application.
Demonstrates hardware dongle application binding:
1. When opened, verifies that the STM32 Hardware Security Dongle is connected.
   If not connected, refuses to open and displays an error dialog.
2. Prompts a pop-up modal asking for the user's password, verified directly
   against the hardware dongle (via APDU USER_VERIFY / client_login).
3. If the hardware dongle is disconnected mid-session, terminates the session
   and closes the application gracefully.
"""

import os
import sys
import time
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext

import secure_bindings
from piv_pkcs11_client import (
    STM32PivClient, encrypt_buffer_hw, decrypt_buffer_hw,
    HAS_PYSCARD, HAS_SERIAL
)

if HAS_PYSCARD:
    from smartcard.System import readers
if HAS_SERIAL:
    import serial.tools.list_ports


class SecureNotepadLoginModal(tk.Toplevel):
    """
    Pop-up dialog verifying user password directly against the STM32 Dongle.
    """
    def __init__(self, parent, client: STM32PivClient, on_authenticated):
        super().__init__(parent)
        self.parent = parent
        self.client = client
        self.on_authenticated = on_authenticated
        self.authenticated_user = None

        self.title("IIT Bombay — Secure Notepad Login (STM32 Dongle)")
        self.geometry("470x330")
        self.resizable(False, False)
        self.configure(bg="#1a1a1a")

        # Load window icon
        ico_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "notepad_icon.ico")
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
        self.geometry(f"{w}x{h}+{x}+{y}")

    def setup_ui(self):
        # Header banner in IITB Navy with gold trim
        header = tk.Frame(self, bg="#002147", height=50, padx=15, pady=10)
        header.pack(fill="x")

        gold_strip = tk.Frame(self, bg="#c69214", height=3)
        gold_strip.pack(fill="x")

        tk.Label(header, text="🔐 IIT BOMBAY • EE DEPT — SECURE NOTEPAD", font=("Segoe UI", 11, "bold"),
                 bg="#002147", fg="#f39c12").pack(side="left")

        body = tk.Frame(self, bg="#1a1a1a", padx=25, pady=15)
        body.pack(fill="both", expand=True)

        mode_name = (self.client.active_mode or "USB").upper()
        tk.Label(body, text=f"Hardware Token Detected ({mode_name}).\n"
                            f"Enter password to unlock hardware-bound application.",
                 font=("Segoe UI", 9), bg="#1a1a1a", fg="#90caf9", justify="left").pack(anchor="w", pady=(0, 12))

        # Check binding config
        binding = secure_bindings.get_binding("notepad")
        bound_user = binding.get("bound_username", "") if binding else ""

        form = tk.Frame(body, bg="#1a1a1a")
        form.pack(fill="x")

        tk.Label(form, text="User Name:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#e0e0e0").grid(row=0, column=0, sticky="w", pady=4)
        self.entry_user = ttk.Entry(form, width=28)
        if bound_user:
            self.entry_user.insert(0, bound_user)
        self.entry_user.grid(row=0, column=1, sticky="ew", pady=4, padx=(10, 0))

        tk.Label(form, text="Dongle Password:", font=("Segoe UI", 9, "bold"),
                 bg="#1a1a1a", fg="#e0e0e0").grid(row=1, column=0, sticky="w", pady=4)
        self.entry_pin = ttk.Entry(form, width=28, show="•")
        self.entry_pin.grid(row=1, column=1, sticky="ew", pady=4, padx=(10, 0))
        self.entry_pin.bind("<Return>", lambda e: self.do_login())

        self.lbl_status = tk.Label(body, text="", font=("Segoe UI", 9), bg="#1a1a1a", fg="#ef5350")
        self.lbl_status.pack(anchor="w", pady=(8, 0))

        # Buttons
        btn_box = tk.Frame(body, bg="#1a1a1a")
        btn_box.pack(fill="x", pady=(15, 0))

        self.btn_unlock = tk.Button(btn_box, text="Unlock Notepad", font=("Segoe UI", 9, "bold"),
                                    bg="#2e7d32", fg="#ffffff", relief="flat", padx=14, pady=5,
                                    command=self.do_login)
        self.btn_unlock.pack(side="right", padx=(6, 0))

        btn_cancel = tk.Button(btn_box, text="Cancel", font=("Segoe UI", 9),
                               bg="#424242", fg="#ffffff", relief="flat", padx=10, pady=5,
                               command=self.on_cancel)
        btn_cancel.pack(side="right")

        if bound_user:
            self.entry_pin.focus_set()
        else:
            self.entry_user.focus_set()

    def do_login(self):
        u = self.entry_user.get().strip()
        p = self.entry_pin.get()

        if not u or not p:
            self.lbl_status.config(text="Please enter both username and password.")
            return

        self.lbl_status.config(text="Verifying credentials with hardware dongle...", fg="#ffa726")
        self.btn_unlock.config(state="disabled")
        self.update_idletasks()

        # Send authentication APDU directly to hardware dongle
        try:
            ok, res = self.client.client_login(u, p)
            if ok:
                self.authenticated_user = res
                self.on_authenticated(res, p)
                self.destroy()
            else:
                self.btn_unlock.config(state="normal")
                self.lbl_status.config(text=f"Authentication Failed: {res}", fg="#ef5350")
        except Exception as e:
            self.btn_unlock.config(state="normal")
            self.lbl_status.config(text=f"Error communicating with dongle: {e}", fg="#ef5350")

    def on_cancel(self):
        self.destroy()
        self.parent.destroy()


class SecureNotepadApp(tk.Tk):
    """
    Main Secure Notepad Window with Mid-Session Disconnect Watcher.
    """
    def __init__(self):
        super().__init__()
        self.withdraw()  # Hide main window until hardware authentication passes

        self.title("Secure Notepad — STM32 Hardware-Protected")
        self.geometry("850x600")
        self.configure(bg="#1e1e1e")

        self.client = STM32PivClient(mode='auto', verbose=False)
        self.current_user = None
        self.current_pin = None
        self.current_filepath = None
        self.is_monitoring = True

        # 1. First: Check if hardware dongle is connected
        if not self.check_dongle_connected():
            messagebox.showerror(
                "Hardware Token Required",
                "❌ Hardware Security Dongle Not Detected!\n\n"
                "Secure Notepad is cryptographically bound to the STM32 Hardware Security Dongle.\n"
                "Access is strictly denied without the physical token.\n\n"
                "Please connect your STM32 dongle to the USB port and try again."
            )
            self.destroy()
            sys.exit(1)

        # 2. Show Pop-up Password Authentication
        SecureNotepadLoginModal(self, self.client, self.on_authenticated)

    def check_dongle_connected(self) -> bool:
        """Verify presence of STM32 Smart Card or Serial Dongle."""
        return self.client.connect()

    def on_authenticated(self, user_record, pin):
        self.current_user = user_record
        self.current_pin = pin
        self.deiconify()  # Reveal Notepad window

        self.setup_ui()
        self.start_disconnect_watcher()

    def setup_ui(self):
        u_name = self.current_user.user_name if self.current_user else "Authenticated User"
        self.title(f"IIT Bombay Secure Notepad [Hardware-Bound] — User: {u_name}")

        # Set window icon
        ico_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "notepad_icon.ico")
        if os.path.exists(ico_path):
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        # Top Bar
        top_bar = tk.Frame(self, bg="#252526", height=38, padx=12, pady=6)
        top_bar.pack(fill="x")

        tk.Label(top_bar, text="📝 IIT Bombay Secure Notepad (EE Dept)", font=("Segoe UI", 10, "bold"),
                 bg="#252526", fg="#f39c12").pack(side="left")

        self.lbl_token_badge = tk.Label(top_bar, text=f"● Token Active: {u_name} (#{self.current_user.user_id})",
                                        font=("Segoe UI", 9, "bold"), bg="#1e3a1e", fg="#00e676", padx=8, pady=2)
        self.lbl_token_badge.pack(side="left", padx=12)

        btn_save = tk.Button(top_bar, text="💾 Save", font=("Segoe UI", 8), bg="#333333", fg="#ffffff",
                             relief="flat", padx=8, pady=2, command=self.save_file)
        btn_save.pack(side="right", padx=3)

        btn_open = tk.Button(top_bar, text="📂 Open", font=("Segoe UI", 8), bg="#333333", fg="#ffffff",
                             relief="flat", padx=8, pady=2, command=self.open_file)
        btn_open.pack(side="right", padx=3)

        # Menu bar
        menubar = tk.Menu(self, bg="#252526", fg="#ffffff", activebackground="#094771")
        self.config(menu=menubar)

        file_menu = tk.Menu(menubar, tearoff=0, bg="#252526", fg="#ffffff")
        menubar.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="New", command=self.new_file, accelerator="Ctrl+N")
        file_menu.add_command(label="Open...", command=self.open_file, accelerator="Ctrl+O")
        file_menu.add_command(label="Save", command=self.save_file, accelerator="Ctrl+S")
        file_menu.add_command(label="Save As...", command=self.save_file_as)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_close)

        # Text Area
        self.txt_editor = scrolledtext.ScrolledText(
            self, bg="#1e1e1e", fg="#d4d4d4",
            font=("Consolas", 11), insertbackground="#ffffff",
            selectbackground="#264f78", padx=15, pady=15, relief="flat", undo=True
        )
        self.txt_editor.pack(fill="both", expand=True)
        self.txt_editor.insert(tk.END, f"# Secure Hardware Protected Document\n# Authenticated Cardholder: {u_name}\n# Timestamp: {time.ctime()}\n\n")

        # Shortcuts
        self.bind("<Control-n>", lambda e: self.new_file())
        self.bind("<Control-o>", lambda e: self.open_file())
        self.bind("<Control-s>", lambda e: self.save_file())

        # Status Footer
        self.footer = tk.Frame(self, bg="#007acc", height=22, padx=10)
        self.footer.pack(fill="x", side="bottom")

        self.lbl_footer = tk.Label(self.footer, text=f"HARDWARE SECURED | Bound User: {u_name} | Dongle Monitoring Active",
                                   font=("Segoe UI", 8), bg="#007acc", fg="#ffffff")
        self.lbl_footer.pack(side="left")

    # --------------------------------------------------------------------------
    # Mid-Session Disconnect Watcher
    # --------------------------------------------------------------------------
    def start_disconnect_watcher(self):
        """Spawns background monitor checking physical presence of dongle every 1 second."""
        watcher = threading.Thread(target=self._watcher_loop, daemon=True)
        watcher.start()

    def _watcher_loop(self):
        while self.is_monitoring:
            connected = False
            if HAS_PYSCARD:
                try:
                    r = readers()
                    if r:
                        connected = True
                except Exception:
                    pass

            if not connected and HAS_SERIAL:
                try:
                    for p in serial.tools.list_ports.comports():
                        if "STMicroelectronics" in p.manufacturer or "0483" in p.hwid or "COM7" in p.device:
                            connected = True
                            break
                except Exception:
                    pass

            if not connected:
                # Dongle was removed mid-session!
                self.is_monitoring = False
                self.after(0, self.on_dongle_disconnected)
                break

            time.sleep(1.0)

    def on_dongle_disconnected(self):
        """Handler invoked immediately when the dongle is unplugged mid-session."""
        self.lbl_footer.config(text="⚠ HARDWARE DONGLE DISCONNECTED! TERMINATING SESSION...", bg="#c62828")
        messagebox.showwarning(
            "Hardware Dongle Disconnected",
            "⚠️ HARDWARE DONGLE DISCONNECTED MID-SESSION!\n\n"
            "The physical security token was unplugged from the USB port.\n"
            "In accordance with hardware zero-trust policy, this secure session\n"
            "is terminated immediately and Secure Notepad will now close.",
            parent=self
        )
        self.destroy()
        sys.exit(0)

    # --------------------------------------------------------------------------
    # File Operations
    # --------------------------------------------------------------------------
    def new_file(self):
        self.current_filepath = None
        self.txt_editor.delete("1.0", tk.END)

    def open_file(self):
        path = filedialog.askopenfilename(title="Open File", filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")], parent=self)
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.txt_editor.delete("1.0", tk.END)
            self.txt_editor.insert(tk.END, content)
            self.current_filepath = path
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read file: {e}", parent=self)

    def save_file(self):
        if not self.current_filepath:
            return self.save_file_as()
        try:
            content = self.txt_editor.get("1.0", tk.END)
            with open(self.current_filepath, "w", encoding="utf-8") as f:
                f.write(content)
            self.lbl_footer.config(text=f"Saved to: {os.path.basename(self.current_filepath)}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save file: {e}", parent=self)

    def save_file_as(self):
        path = filedialog.asksaveasfilename(title="Save As", defaultextension=".txt",
                                            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")], parent=self)
        if not path:
            return
        self.current_filepath = path
        self.save_file()

    def encrypt_with_dongle(self):
        """Encrypts current document content with Hardware AES-256 Key on Dongle."""
        text = self.txt_editor.get("1.0", tk.END)
        out_path = filedialog.asksaveasfilename(title="Save Dongle-Encrypted Ciphertext", defaultextension=".enc",
                                                filetypes=[("Encrypted Files", "*.enc")], parent=self)
        if not out_path:
            return

        try:
            pt_bytes = text.encode("utf-8")
            ct_bytes = encrypt_buffer_hw(self.client, 1, pt_bytes)
            with open(out_path, "wb") as f:
                f.write(ct_bytes)
            messagebox.showinfo("Encrypted", f"Document encrypted using Hardware Key #01!\nSaved to: {os.path.basename(out_path)}", parent=self)
        except Exception as e:
            messagebox.showerror("Error", f"Hardware encryption failed: {e}", parent=self)

    def decrypt_with_dongle(self):
        """Decrypts a .enc file using Hardware AES-256 Key on Dongle and opens in editor."""
        path = filedialog.askopenfilename(title="Open Dongle-Encrypted File", filetypes=[("Encrypted Files", "*.enc")], parent=self)
        if not path:
            return

        try:
            with open(path, "rb") as f:
                ct_bytes = f.read()
            pt_bytes = decrypt_buffer_hw(self.client, 1, ct_bytes)
            text = pt_bytes.decode("utf-8", errors="replace")
            self.txt_editor.delete("1.0", tk.END)
            self.txt_editor.insert(tk.END, text)
            messagebox.showinfo("Decrypted", f"Document decrypted successfully using Hardware Key #01!", parent=self)
        except Exception as e:
            messagebox.showerror("Error", f"Hardware decryption failed: {e}", parent=self)

    def on_close(self):
        self.is_monitoring = False
        self.client.disconnect()
        self.destroy()


def main():
    app = SecureNotepadApp()
    app.mainloop()


if __name__ == "__main__":
    main()
