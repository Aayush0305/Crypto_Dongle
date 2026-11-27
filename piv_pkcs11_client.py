"""
piv_pkcs11_client.py
--------------------
Unified client library for STM32H753 PIV Smart Card & Crypto Dongle.
Supports transport over:
  1. PC/SC Smart Card Subsystem (via pyscard / winscard.dll for CCID)
  2. USB CDC Virtual COM Port (via pyserial)

Implements:
  - NIST SP 800-73 PIV standard APDUs
  - Multi-User Management Engine (Username, Designation, Password, Validity, Office, Role)
  - PKCS#11 v2.40 high-level API wrapper
  - Hardware AES-256 encryption/decryption and SD file vault commands
"""

import os
import sys
import time
import struct
import secrets
from datetime import datetime

# APDU Classes
CLA_ISO7816            = 0x00
CLA_PROPRIETARY        = 0x80

# PIV Standard Instructions (CLA = 0x00)
INS_SELECT             = 0xA4
INS_PIV_VERIFY         = 0x20
INS_PIV_CHANGE_REF     = 0x24
INS_PIV_RESET_RETRY    = 0x2C
INS_PIV_GENERAL_AUTH   = 0x87
INS_PIV_GET_DATA       = 0xCB
INS_PIV_PUT_DATA       = 0xDB

# Admin & Multi-User Management Instructions (CLA = 0x80)
INS_ADMIN_LOGIN        = 0x20
INS_ADMIN_LOGOUT       = 0x21
INS_USER_ADD           = 0x22
INS_USER_REMOVE        = 0x23
INS_USER_LIST          = 0x24
INS_USER_GET           = 0x25
INS_USER_VERIFY        = 0x26
INS_USER_LOGOUT        = 0x27
INS_USER_COMPLETE_2FA  = 0x28
INS_FIDO_LIST_CREDS    = 0x29
INS_FIDO_DELETE_CRED   = 0x2A

# Proprietary Key & Vault Instructions (CLA = 0x80)
INS_GENERATE_KEY       = 0x40
INS_IMPORT_KEY         = 0x42
INS_LIST_KEYS          = 0x44
INS_DELETE_KEY         = 0x4E
INS_ENCRYPT_DATA       = 0x50
INS_DECRYPT_DATA       = 0x52
INS_LIST_FILES         = 0x60
INS_WRITE_FILE_CHUNK   = 0x62
INS_READ_FILE_CHUNK    = 0x64
INS_DELETE_FILE        = 0x66
INS_COMPUTE_HASH       = 0x68

# PIV Tags
TAG_DISCOVERY          = 0x7E
TAG_CHUID              = 0x5FC102
TAG_CERT_PIV_AUTH      = 0x5FC105
TAG_CCC                = 0x5FC107
TAG_PRINTED_INFO       = 0x5FC108

# PIV AID
PIV_AID                = bytes([0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00])

# Status Words
SW_OK                  = 0x9000
SW_AUTH_BLOCKED        = 0x6983
SW_SECURITY_NOT_SAT    = 0x6982
SW_RECORD_NOT_FOUND    = 0x6A83

INS_NAMES = {
    INS_SELECT: "SELECT",
    INS_PIV_VERIFY: "PIV_VERIFY_PIN",
    INS_PIV_CHANGE_REF: "PIV_CHANGE_REF",
    INS_PIV_RESET_RETRY: "PIV_RESET_RETRY",
    INS_PIV_GENERAL_AUTH: "PIV_GENERAL_AUTH",
    INS_PIV_GET_DATA: "PIV_GET_DATA",
    INS_ADMIN_LOGIN: "ADMIN_LOGIN",
    INS_ADMIN_LOGOUT: "ADMIN_LOGOUT",
    INS_USER_ADD: "USER_ADD",
    INS_USER_REMOVE: "USER_REMOVE",
    INS_USER_LIST: "USER_LIST",
    INS_USER_GET: "USER_GET",
    INS_USER_VERIFY: "USER_VERIFY",
    INS_USER_LOGOUT: "USER_LOGOUT",
    INS_USER_COMPLETE_2FA: "USER_COMPLETE_2FA",
    INS_FIDO_LIST_CREDS: "FIDO_LIST_CREDS",
    INS_FIDO_DELETE_CRED: "FIDO_DELETE_CRED",
    INS_GENERATE_KEY: "GENERATE_KEY",
    INS_IMPORT_KEY: "IMPORT_KEY",
    INS_LIST_KEYS: "LIST_KEYS",
    INS_DELETE_KEY: "DELETE_KEY",
    INS_ENCRYPT_DATA: "ENCRYPT_DATA",
    INS_DECRYPT_DATA: "DECRYPT_DATA",
    INS_LIST_FILES: "LIST_FILES",
    INS_WRITE_FILE_CHUNK: "WRITE_FILE_CHUNK",
    INS_READ_FILE_CHUNK: "READ_FILE_CHUNK",
    INS_DELETE_FILE: "DELETE_FILE"
}

# Optional imports for CCID (pyscard) and Serial (pyserial)
try:
    from smartcard.System import readers
    from smartcard.util import toHexString, toBytes
    HAS_PYSCARD = True
except ImportError:
    HAS_PYSCARD = False

try:
    import serial
    import serial.tools.list_ports
    HAS_SERIAL = True
except ImportError:
    HAS_SERIAL = False

try:
    import requests
    from fido2.hid import CtapHidDevice
    from fido2.client import Fido2Client, DefaultClientDataCollector, UserInteraction
    from fido2.webauthn import PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions, AttestedCredentialData
    from fido2.cose import ES256
    HAS_FIDO2 = True

    class DongleUserInteraction(UserInteraction):
        def __init__(self, prompt_callback=None):
            self.prompt_callback = prompt_callback

        def prompt_up(self) -> None:
            if self.prompt_callback:
                self.prompt_callback()
            else:
                print("\n[ACTION REQUIRED] >> Yellow LED is blinking. Please press User Button B1 (Blue Button) on the STM32 board! <<\n", flush=True)

    try:
        from fido2.client.windows import WindowsClient
        HAS_WINDOWS_CLIENT = True
    except Exception:
        HAS_WINDOWS_CLIENT = False
        WindowsClient = None

except ImportError:
    HAS_FIDO2 = False
    HAS_WINDOWS_CLIENT = False
    WindowsClient = None
    DongleUserInteraction = None


def _verify_rp_relaxed(rp_id, origin):
    if rp_id in ("localhost", "127.0.0.1") and ("localhost" in origin or "127.0.0.1" in origin):
        return True
    try:
        from fido2.client import verify_rp_id
        return verify_rp_id(rp_id, origin)
    except Exception:
        return True


class UserRecord:
    def __init__(self, user_id, is_active, user_name, designation, validity_from, validity_to, office, role):
        self.user_id = user_id
        self.is_active = bool(is_active)
        self.user_name = user_name
        self.designation = designation
        self.validity_from = validity_from
        self.validity_to = validity_to
        self.office = office
        self.role = role

    def is_valid_now(self):
        try:
            today = datetime.now().strftime("%Y-%m-%d")
            return self.validity_from <= today <= self.validity_to
        except Exception:
            return True

    def __repr__(self):
        return (f"<User #{self.user_id} {self.user_name} ({self.role}) | "
                f"{self.designation} | {self.office} | Valid: {self.validity_from} to {self.validity_to}>")


class STM32PivClient:
    """
    Client for communicating with STM32H753 PIV Smart Card over CCID or Serial.
    """
    def __init__(self, mode='auto', port='COM7', reader_name=None, log_callback=None, verbose=True):
        self.mode = mode               # 'pcsc', 'serial', or 'auto'
        self.port = port
        self.reader_name = reader_name
        self.log_callback = log_callback
        self.verbose = verbose

        self.pcsc_connection = None
        self.ser = None
        self.active_mode = None
        self.target_user_id = 0x00

    def set_target_user_id(self, user_id: int):
        """Set targeted user ID for multi-user vault and key isolation (e.g., 1 for Admin, 2..16 for Client)."""
        self.target_user_id = int(user_id) if user_id else 0x00

    def log(self, msg):
        if self.verbose:
            print(msg)
        if self.log_callback:
            self.log_callback(msg)

    def connect(self):
        """Connect using PC/SC Smart Card (CCID) or verified Serial CDC."""
        # Try PC/SC first if requested or auto
        if self.mode in ('auto', 'pcsc') and HAS_PYSCARD:
            try:
                r_list = readers()
                if r_list:
                    target_reader = None
                    if self.reader_name:
                        for r in r_list:
                            if self.reader_name.lower() in str(r).lower():
                                target_reader = r
                                break
                    if not target_reader:
                        target_reader = r_list[0]

                    conn = target_reader.createConnection()
                    conn.connect()
                    # Verify responsive smart card by selecting PIV AID
                    apdu_select = [0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00]
                    data, sw1, sw2 = conn.transmit(apdu_select)
                    sw = (sw1 << 8) | sw2
                    if sw == SW_OK:
                        self.pcsc_connection = conn
                        self.active_mode = 'pcsc'
                        self.log(f"[CONNECT] Connected and verified STM32 PIV Smart Card on: {target_reader}")
                        return True
                    else:
                        try:
                            conn.disconnect()
                        except Exception:
                            pass
            except Exception as e:
                self.pcsc_connection = None
                self.active_mode = None
                if self.mode == 'pcsc':
                    self.log(f"[CONNECT ERROR] PC/SC connection failed: {e}")
                    return False

        # Fall back to Serial only if explicitly requested or verified
        if self.mode in ('auto', 'serial') and HAS_SERIAL:
            try:
                s = serial.Serial(self.port, 115200, timeout=1.0)
                time.sleep(0.1)
                s.reset_input_buffer()
                apdu_frame = bytes([0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00])
                s.write(apdu_frame)
                resp = s.read(64)
                if len(resp) >= 2 and ((resp[-2] << 8) | resp[-1]) == SW_OK:
                    self.ser = s
                    self.active_mode = 'serial'
                    self.log(f"[CONNECT] Connected and verified STM32 CDC Serial on {self.port}")
                    return True
                else:
                    s.close()
            except Exception as e:
                if self.mode == 'serial':
                    self.log(f"[CONNECT ERROR] Serial connection failed on {self.port}: {e}")
                    return False

        self.pcsc_connection = None
        self.ser = None
        self.active_mode = None
        self.log("[CONNECT ERROR] No suitable STM32 crypto dongle connection established.")
        return False

    def disconnect(self):
        if self.pcsc_connection:
            try:
                if hasattr(self.pcsc_connection, 'component') and hasattr(self.pcsc_connection.component, 'disposition'):
                    self.pcsc_connection.component.disposition = 0
                self.pcsc_connection.disconnect()
            except Exception:
                pass
            self.pcsc_connection = None

        if self.ser and self.ser.is_open:
            try:
                self.ser.close()
            except Exception:
                pass
            self.ser = None

        self.active_mode = None
        self.log("[DISCONNECT] Disconnected from smart card.")

    def is_connected(self):
        if self.active_mode == 'pcsc' and self.pcsc_connection:
            return True
        if self.active_mode == 'serial' and self.ser and self.ser.is_open:
            return True
        return False

    def test_connection(self) -> bool:
        """Actively test if smart card is alive and responding to APDUs."""
        if not self.is_connected():
            return False
        try:
            sw, _ = self.send_apdu(CLA_ISO7816, INS_SELECT, 0x04, 0x00, PIV_AID)
            return sw == SW_OK
        except Exception:
            self.disconnect()
            return False

    def send_apdu(self, cla, ins, p1, p2, payload=b'', le=None):
        """Transmit raw ISO 7816-4 APDU frame and return (sw, response_data)."""
        if not self.is_connected():
            raise RuntimeError("Cannot send APDU: smart card is not connected.")

        header = bytes([cla, ins, p1, p2])
        lc = len(payload)
        if lc > 0:
            frame = header + bytes([lc]) + payload + (bytes([le]) if le is not None else b'')
        else:
            frame = header + (bytes([le]) if le is not None else b'')

        ins_name = INS_NAMES.get(ins, f"0x{ins:02X}")
        raw_hex = frame.hex(' ').upper()
        raw_display = (raw_hex[:75] + "...") if len(raw_hex) > 75 else raw_hex
        le_str = f" Le:{le:02X}" if le is not None else ""
        self.log(f"[APDU TX] CLA:{cla:02X} INS:{ins:02X} ({ins_name}) P1:{p1:02X} P2:{p2:02X} Lc:{lc}{le_str} | {raw_display}")

        if self.active_mode == 'pcsc':
            apdu_list = list(frame)
            try:
                data, sw1, sw2 = self.pcsc_connection.transmit(apdu_list)
            except Exception as ex:
                err_str = str(ex).lower()
                if "0x80100068" in err_str or "reset" in err_str:
                    # Smart card was reset by PC/SC or another process; reconnect handle and retry APDU once
                    self.log("[APDU] Smart card was reset by subsystem, reconnecting handle and retrying...")
                    try:
                        self.pcsc_connection.connect()
                        data, sw1, sw2 = self.pcsc_connection.transmit(apdu_list)
                    except Exception:
                        self.disconnect()
                        raise ex
                else:
                    self.disconnect()
                    raise ex
            sw = (sw1 << 8) | sw2
            resp_bytes = bytes(data)
        else:
            try:
                self.ser.write(frame)
                resp = self.ser.read(2048)
                if len(resp) < 2:
                    self.disconnect()
                    raise RuntimeError("No or incomplete APDU response received from serial port")
                sw = (resp[-2] << 8) | resp[-1]
                resp_bytes = resp[:-2]
            except Exception as ex:
                self.disconnect()
                raise ex

        sw_desc = "0x9000 (OK)" if sw == SW_OK else f"0x{sw:04X} (ERR/STATUS)"
        resp_hex = resp_bytes.hex(' ').upper()
        resp_display = (resp_hex[:75] + "...") if len(resp_hex) > 75 else resp_hex
        self.log(f"[APDU RX] SW:{sw_desc} DataLen:{len(resp_bytes)}B | {resp_display}")

        return sw, resp_bytes

    # --------------------------------------------------------------------------
    # PIV Standard Operations (NIST SP 800-73)
    # --------------------------------------------------------------------------

    def select_piv_aid(self):
        """Select NIST SP 800-73 PIV Application AID."""
        sw, data = self.send_apdu(CLA_ISO7816, INS_SELECT, 0x04, 0x00, PIV_AID)
        return sw == SW_OK, data

    def piv_get_data(self, tag):
        """Retrieve PIV Data Object (e.g. CHUID 0x5FC102, Discovery 0x7E, CCC 0x5FC107, Printed 0x5FC108)."""
        if tag <= 0xFF:
            tag_bytes = bytes([0x5C, 0x01, tag])
        elif tag <= 0xFFFF:
            tag_bytes = bytes([0x5C, 0x02, (tag >> 8) & 0xFF, tag & 0xFF])
        else:
            tag_bytes = bytes([0x5C, 0x03, (tag >> 16) & 0xFF, (tag >> 8) & 0xFF, tag & 0xFF])

        sw, data = self.send_apdu(CLA_ISO7816, INS_PIV_GET_DATA, 0x3F, 0xFF, tag_bytes)
        return sw, data

    def piv_verify_pin(self, pin_str):
        """Verify Cardholder PIN / User Password (INS 0x20)."""
        pin_bytes = pin_str.encode('utf-8')
        sw, _ = self.send_apdu(CLA_ISO7816, INS_PIV_VERIFY, 0x00, 0x80, pin_bytes)
        return sw == SW_OK, sw

    def piv_get_pin_retries(self):
        """Query remaining PIN retries without attempting authentication."""
        sw, _ = self.send_apdu(CLA_ISO7816, INS_PIV_VERIFY, 0x00, 0x80, b'')
        if sw & 0xFFF0 == 0x63C0:
            return sw & 0x0F
        elif sw == SW_OK:
            return 3
        return 0

    def piv_change_pin(self, old_pin_str, new_pin_str):
        """Change active user PIN (INS 0x24). Card verifies the old PIN before storing the new one.
        Data: [old_len][old PIN][new_len][new PIN]."""
        old_b = old_pin_str.encode('utf-8')
        new_b = new_pin_str.encode('utf-8')
        payload = bytes([len(old_b)]) + old_b + bytes([len(new_b)]) + new_b
        sw, _ = self.send_apdu(CLA_ISO7816, INS_PIV_CHANGE_REF, 0x00, 0x80, payload)
        return sw == SW_OK

    def piv_general_authenticate(self, challenge_bytes):
        """
        Execute PIV GENERAL AUTHENTICATE challenge-response using hardware AES-256.
        Dynamic Authentication Template Tag 0x7C / Tag 0x81.
        """
        chal_len = len(challenge_bytes)
        template = bytes([0x7C, chal_len + 2, 0x81, chal_len]) + challenge_bytes
        sw, data = self.send_apdu(CLA_ISO7816, INS_PIV_GENERAL_AUTH, 0x01, 0x9A, template)
        if sw == SW_OK and len(data) >= 4 and data[0] == 0x7C:
            idx = 2
            while idx < len(data):
                tag = data[idx]
                length = data[idx + 1]
                idx += 2
                if tag == 0x82:
                    return True, data[idx:idx+length]
                idx += length
            return True, data[2:]
        return False, data

    # --------------------------------------------------------------------------
    # Multi-User & Admin Management Operations
    # --------------------------------------------------------------------------

    def admin_login(self, admin_password):
        """Authenticate Admin session on card (INS 0x20 with CLA 0x80)."""
        pw_bytes = admin_password.encode('utf-8')
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_ADMIN_LOGIN, 0x00, 0x00, pw_bytes)
        if sw == SW_OK:
            self.set_target_user_id(1)
        return sw == SW_OK

    def admin_logout(self):
        """End Admin session on card."""
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_ADMIN_LOGOUT, 0x00, 0x00)
        self.set_target_user_id(0)
        return sw == SW_OK

    def add_user(self, user_name, designation, password, validity_from, validity_to, office, role):
        """
        Add or update a user on the smart card.
        Requires authenticated Admin session.
        Fields:
          user_name: string (up to 31 chars)
          designation: string (up to 31 chars)
          password: user password / PIN
          validity_from: 'YYYY-MM-DD'
          validity_to: 'YYYY-MM-DD'
          office: string (up to 31 chars)
          role: string (up to 15 chars, e.g. 'Admin', 'Operator', 'User', 'Auditor')
        """
        un_bytes = user_name.encode('utf-8')
        des_bytes = designation.encode('utf-8')
        pw_bytes = password.encode('utf-8')
        vf_bytes = validity_from.encode('utf-8')[:10]
        vt_bytes = validity_to.encode('utf-8')[:10]
        off_bytes = office.encode('utf-8')
        role_bytes = role.encode('utf-8')

        if len(vf_bytes) < 10 or len(vt_bytes) < 10:
            raise ValueError("Validity dates must be formatted as YYYY-MM-DD")

        payload = (bytes([len(un_bytes)]) + un_bytes +
                   bytes([len(des_bytes)]) + des_bytes +
                   bytes([len(pw_bytes)]) + pw_bytes +
                   vf_bytes + vt_bytes +
                   bytes([len(off_bytes)]) + off_bytes +
                   bytes([len(role_bytes)]) + role_bytes)

        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_USER_ADD, 0x00, 0x00, payload)
        if sw == SW_OK and len(data) >= 1:
            assigned_id = data[0]
            return True, assigned_id
        return False, None

    def remove_user(self, user_id=0, user_name=""):
        """Remove user by User ID (1..16) or Username string."""
        if user_id > 1:
            sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_USER_REMOVE, user_id, 0x00)
        elif user_name:
            sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_USER_REMOVE, 0x00, 0x00, user_name.encode('utf-8'))
        else:
            raise ValueError("Must specify either user_id > 1 or user_name")
        return sw == SW_OK

    def list_users(self):
        """
        List all active users configured on the smart card.
        Supports paging and fallback to get_user() if firmware truncates entries.
        Returns list of UserRecord objects.
        """
        users = []
        seen_ids = set()
        next_p1 = 0
        paging_supported = True

        while True:
            sw, data = self.send_apdu(CLA_PROPRIETARY, INS_USER_LIST, next_p1, 0x00, le=0x00)
            if sw != SW_OK or len(data) < 1:
                break

            count = data[0]
            if count == 0:
                break

            idx = 1
            batch = []
            for _ in range(count):
                if idx + 2 > len(data):
                    break
                u_id = data[idx]
                is_active = data[idx + 1]
                idx += 2

                # Username
                un_len = data[idx]
                idx += 1
                u_name = data[idx:idx+un_len].decode('utf-8', errors='replace')
                idx += un_len

                # Designation
                des_len = data[idx]
                idx += 1
                u_desig = data[idx:idx+des_len].decode('utf-8', errors='replace')
                idx += des_len

                # Validity From / To
                u_vf = data[idx:idx+10].decode('utf-8', errors='replace')
                idx += 10
                u_vt = data[idx:idx+10].decode('utf-8', errors='replace')
                idx += 10

                # Office
                off_len = data[idx]
                idx += 1
                u_office = data[idx:idx+off_len].decode('utf-8', errors='replace')
                idx += off_len

                # Role
                role_len = data[idx]
                idx += 1
                u_role = data[idx:idx+role_len].decode('utf-8', errors='replace')
                idx += role_len

                rec = UserRecord(u_id, is_active, u_name, u_desig, u_vf, u_vt, u_office, u_role)
                batch.append(rec)

            if not batch:
                break

            new_batch_users = [u for u in batch if u.user_id not in seen_ids]
            if not new_batch_users:
                # Firmware does not support p1 paging, fallback to querying individual slots
                paging_supported = False
                break

            for u in new_batch_users:
                seen_ids.add(u.user_id)
                users.append(u)

            last_id = max(u.user_id for u in batch)
            if last_id >= 16:
                break
            next_p1 = last_id + 1

        # Fallback check: only if p1 paging was not supported by older firmware
        if users and not paging_supported:
            highest_seen = max(seen_ids)
            if highest_seen < 16:
                for uid in range(highest_seen + 1, 17):
                    try:
                        u = self.get_user(uid)
                        if u and u.is_active and u.user_id not in seen_ids:
                            seen_ids.add(u.user_id)
                            users.append(u)
                    except Exception:
                        pass

        users.sort(key=lambda x: x.user_id)
        return users

    def get_user(self, user_id):
        """Get details for specific User ID."""
        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_USER_GET, user_id, 0x00)
        if sw != SW_OK or len(data) < 26:
            return None

        idx = 0
        u_id = data[idx]
        is_active = data[idx + 1]
        idx += 2

        un_len = data[idx]
        idx += 1
        u_name = data[idx:idx+un_len].decode('utf-8', errors='replace')
        idx += un_len

        des_len = data[idx]
        idx += 1
        u_desig = data[idx:idx+des_len].decode('utf-8', errors='replace')
        idx += des_len

        u_vf = data[idx:idx+10].decode('utf-8', errors='replace')
        idx += 10
        u_vt = data[idx:idx+10].decode('utf-8', errors='replace')
        idx += 10

        off_len = data[idx]
        idx += 1
        u_office = data[idx:idx+off_len].decode('utf-8', errors='replace')
        idx += off_len

        role_len = data[idx]
        idx += 1
        u_role = data[idx:idx+role_len].decode('utf-8', errors='replace')
        idx += role_len

        return UserRecord(u_id, is_active, u_name, u_desig, u_vf, u_vt, u_office, u_role)

    def user_verify(self, user_id, password):
        """Authenticate user by user_id and password, setting them as active user session."""
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_USER_VERIFY, user_id, 0x00, password.encode('utf-8'))
        return sw == SW_OK

    def user_logout(self):
        """End user session on card."""
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_USER_LOGOUT, 0x00, 0x00)
        self.set_target_user_id(0)
        return sw == SW_OK

    def client_login(self, username, password):
        """
        Authenticate client user by username and password.
        Queries the user list, finds the matching active user, and sends USER_VERIFY.
        Returns (success: bool, user_or_err: UserRecord or str)
        """
        users = self.list_users()
        matching = [u for u in users if u.user_name == username.strip() and u.is_active]
        if not matching:
            matching = [u for u in users if u.user_name.lower() == username.strip().lower() and u.is_active]
        if not matching:
            return False, f"User '{username}' not found on smart card."
        target_user = matching[0]
        if not target_user.is_valid_now():
            return False, f"User account validity expired ({target_user.validity_from} to {target_user.validity_to})."

        ok = self.user_verify(target_user.user_id, password)
        if ok:
            self.set_target_user_id(target_user.user_id)
            return True, target_user
        else:
            return False, "Invalid password or authentication blocked."

    def complete_user_2fa(self, token_bytes: bytes = b''):
        """
        Complete 2-Factor Authentication for the currently verified user session (INS 0x28).
        Sends the 2FA token granted by the FIDO2 WebAuthn authentication server.
        """
        if not token_bytes or len(token_bytes) < 16:
            token_bytes = bytes(32)  # 32-byte default token if none provided
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_USER_COMPLETE_2FA, 0x00, 0x00, token_bytes)
        return sw == SW_OK

    def perform_fido2_2fa(self, username: str, server_url: str = "http://localhost:5000", prompt_callback=None) -> tuple[bool, str]:
        """
        Executes end-to-end 2FA:
        1. Requests authentication challenge from FIDO2 server.
        2. Signs challenge with STM32 FIDO2 HID Authenticator (Interface 1), awaiting Button B1 touch.
        3. Sends assertion to server and receives 2FA token.
        4. Transmits 2FA token to STM32 Smart Card (Interface 0) to unlock card operations.
        Returns (success: bool, token_or_err: str).
        """
        if not HAS_FIDO2:
            return False, "fido2 and requests Python libraries are required for 2FA"

        try:
            # Step 1: Request authentication challenge options
            opt_resp = requests.post(f"{server_url}/api/authenticate/options", json={"username": username}, timeout=5)
            if opt_resp.status_code != 200:
                err = opt_resp.json().get("error", opt_resp.text)
                return False, f"Server error requesting challenge: {err}"
            options = opt_resp.json()
            session_id = options.get("sessionId", "")

            # Step 2: Locate CTAP HID device or fallback to Windows WebAuthn API
            fido_client = None
            dev = None
            try:
                for d in CtapHidDevice.list_devices():
                    dev = d
                    break
            except Exception:
                dev = None

            cdc = DefaultClientDataCollector(server_url, verify=_verify_rp_relaxed)
            if dev:
                interaction = DongleUserInteraction(prompt_callback) if DongleUserInteraction else None
                fido_client = Fido2Client(dev, cdc, user_interaction=interaction)
            elif HAS_WINDOWS_CLIENT and WindowsClient.is_available():
                if prompt_callback:
                    prompt_callback()
                fido_client = WindowsClient(cdc)
            else:
                return False, "FIDO2 USB HID security key interface not found (On Windows, run as Administrator or authenticate via Browser WebAuthn Portal)"

            # Step 3: Sign challenge using FIDO client with Button B1 user interaction
            pk_options = PublicKeyCredentialRequestOptions.from_dict(options["publicKey"])
            auth_res = fido_client.get_assertion(pk_options)
            resp = auth_res.get_response(0)
            assertion_dict = dict(resp)

            # Step 4: Verify assertion with server
            verify_resp = requests.post(f"{server_url}/api/authenticate/verify", json={
                "username": username,
                "sessionId": session_id,
                "assertion": assertion_dict
            }, timeout=5)
            if verify_resp.status_code != 200:
                err = verify_resp.json().get("error", verify_resp.text)
                return False, f"Server assertion verification failed: {err}"
            ver_data = verify_resp.json()
            token_hex = ver_data.get("token", "")
            if not token_hex:
                return False, "Server did not issue a 2FA completion token"

            # Step 5: Send token via CCID to unlock user session on card
            token_bytes = bytes.fromhex(token_hex)
            ok = self.complete_user_2fa(token_bytes)
            if not ok:
                return False, "Smart card rejected 2FA completion token (APDU error)"

            return True, token_hex
        except Exception as e:
            return False, str(e)

    def register_fido2_credential(self, username: str, display_name: str = "", server_url: str = "http://localhost:5000", prompt_callback=None) -> tuple[bool, str]:
        """
        Provisions a FIDO2 credential for the user on Interface 1 and registers it with the server.
        Returns (success: bool, cred_id_or_err: str).
        """
        if not HAS_FIDO2:
            return False, "fido2 and requests Python libraries are required for FIDO2 registration"

        try:
            # Step 1: Request registration options
            opt_resp = requests.post(f"{server_url}/api/register/options", json={
                "username": username,
                "displayName": display_name or username
            }, timeout=5)
            if opt_resp.status_code != 200:
                err = opt_resp.json().get("error", opt_resp.text)
                return False, f"Server error requesting registration options: {err}"
            options = opt_resp.json()

            # Step 2: Locate CTAP HID device or fallback to Windows WebAuthn API
            fido_client = None
            dev = None
            try:
                for d in CtapHidDevice.list_devices():
                    dev = d
                    break
            except Exception:
                dev = None

            cdc = DefaultClientDataCollector(server_url, verify=_verify_rp_relaxed)
            if dev:
                interaction = DongleUserInteraction(prompt_callback) if DongleUserInteraction else None
                fido_client = Fido2Client(dev, cdc, user_interaction=interaction)
            elif HAS_WINDOWS_CLIENT and WindowsClient.is_available():
                if prompt_callback:
                    prompt_callback()
                fido_client = WindowsClient(cdc)
            else:
                return False, "FIDO2 USB HID security key interface not found (On Windows, run as Administrator or register via Browser WebAuthn Portal)"

            # Step 3: Make credential on dongle with Button B1 user interaction
            pk_options = PublicKeyCredentialCreationOptions.from_dict(options["publicKey"])
            reg_resp = fido_client.make_credential(pk_options)
            reg_dict = dict(reg_resp)

            # Step 4: Verify and register with server
            verify_resp = requests.post(f"{server_url}/api/register/verify", json={
                "username": username,
                "displayName": display_name or username,
                "credential": reg_dict
            }, timeout=5)
            if verify_resp.status_code != 200:
                err = verify_resp.json().get("error", verify_resp.text)
                return False, f"Server registration verification failed: {err}"
            ver_data = verify_resp.json()
            cred_id = ver_data.get("credential_id", "")
            return True, cred_id
        except Exception as e:
            return False, str(e)

    def list_dongle_fido_credentials(self) -> list[dict]:
        """
        Query hardware dongle via APDU (INS 0x29) for all FIDO2 credentials
        persisted on the MicroSD card (/FIDO/CREDENTIALS.DAT).
        Reconstructs AttestedCredentialData for each credential.
        Returns a list of dicts:
            [{
                "username": str,
                "display_name": str,
                "cred_id": str (hex),
                "cred_data": str (hex),
                "sign_count": int,
                "rp_id": str
            }, ...]
        """
        credentials = []
        try:
            # Query count (P1 = 0xFF)
            sw, data = self.send_apdu(CLA_PROPRIETARY, INS_FIDO_LIST_CREDS, 0xFF, 0x00)
            if sw != SW_OK or not data:
                return credentials
            count = data[0]
            if count == 0:
                return credentials

            # Query each slot 0..15
            for slot in range(16):
                sw, cred_bytes = self.send_apdu(CLA_PROPRIETARY, INS_FIDO_LIST_CREDS, slot, 0x00)
                if sw != SW_OK or len(cred_bytes) < 32 + 64 + 4 + 1:
                    continue

                idx = 0
                cred_id = cred_bytes[idx:idx+32]
                idx += 32

                pub_key = cred_bytes[idx:idx+64]
                idx += 64

                sign_count = struct.unpack('>I', cred_bytes[idx:idx+4])[0]
                idx += 4

                user_id_len = cred_bytes[idx]
                idx += 1

                user_id_bytes = cred_bytes[idx:idx+user_id_len]
                idx += user_id_len
                username = user_id_bytes.decode('utf-8', errors='ignore')

                rp_id = "localhost"
                if idx < len(cred_bytes):
                    rp_id_len = cred_bytes[idx]
                    idx += 1
                    rp_bytes = cred_bytes[idx:idx+rp_id_len]
                    rp_id = rp_bytes.decode('utf-8', errors='ignore')

                # Reconstruct AttestedCredentialData
                cred_data_hex = ""
                if HAS_FIDO2 and len(pub_key) == 64:
                    try:
                        cose_key = ES256({
                            1: 2,       # EC2 key type
                            3: -7,      # ES256 algorithm
                            -1: 1,      # P-256 curve
                            -2: pub_key[:32],  # X coordinate
                            -3: pub_key[32:]   # Y coordinate
                        })
                        acd = AttestedCredentialData.create(b'\x00' * 16, cred_id, cose_key)
                        cred_data_hex = bytes(acd).hex()
                    except Exception as ex:
                        print(f"[FIDO2 SYNC] Error reconstructing AttestedCredentialData: {ex}")

                credentials.append({
                    "username": username,
                    "display_name": username,
                    "cred_id": cred_id.hex(),
                    "cred_data": cred_data_hex,
                    "sign_count": sign_count,
                    "rp_id": rp_id
                })
        except Exception as e:
            print(f"[FIDO2 SYNC] Error querying dongle credentials: {e}")

        return credentials

    def delete_dongle_fido_credential(self, username: str = "", cred_id_hex: str = "", delete_all: bool = False) -> bool:
        """
        Permanently delete a FIDO2 credential from the hardware dongle's MicroSD card.
        - delete_all=True: Wipes all stored credentials (P1=0xFF).
        - cred_id_hex: Deletes specific credential by 32-byte hex ID (P1=0x01).
        - username: Deletes credentials associated with username (P1=0x00).
        Returns True if successful (SW: 0x9000).
        """
        try:
            if delete_all:
                sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_FIDO_DELETE_CRED, 0xFF, 0x00)
                return sw == SW_OK
            elif cred_id_hex:
                raw_cid = bytes.fromhex(cred_id_hex.strip())
                sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_FIDO_DELETE_CRED, 0x01, 0x00, raw_cid)
                return sw == SW_OK
            elif username:
                sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_FIDO_DELETE_CRED, 0x00, 0x00, username.strip().encode('utf-8'))
                return sw == SW_OK
            else:
                return False
        except Exception as e:
            self.log(f"[FIDO2 DELETE ERROR] {e}")
            return False


    # --------------------------------------------------------------------------
    # Cryptographic Key Manager & Hardware AES Operations
    # --------------------------------------------------------------------------

    def generate_key(self, key_id):
        """Generate random 256-bit AES key on smart card."""
        p1 = self.target_user_id if self.target_user_id else 0x01
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_GENERATE_KEY, p1, key_id)
        return sw == SW_OK

    def import_key(self, key_id, key_bytes):
        """Import 32-byte AES-256 key into smart card storage."""
        if len(key_bytes) != 32:
            raise ValueError("AES-256 key must be exactly 32 bytes")
        p1 = self.target_user_id if self.target_user_id else 0x01
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_IMPORT_KEY, p1, key_id, key_bytes)
        return sw == SW_OK

    def list_keys(self):
        """List stored key IDs."""
        p2 = self.target_user_id if self.target_user_id else 0x00
        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_LIST_KEYS, 0x00, p2, le=0x00)
        if sw == SW_OK:
            return list(data)
        return []

    def delete_key(self, key_id):
        """Delete key from card."""
        p1 = self.target_user_id if self.target_user_id else 0x00
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_DELETE_KEY, p1, key_id)
        return sw == SW_OK

    def encrypt_block(self, key_id, iv, plaintext_block):
        """Encrypt multiple of 16 bytes using Hardware CRYP AES-256-CBC."""
        if len(iv) != 16:
            raise ValueError("IV must be 16 bytes")
        if len(plaintext_block) % 16 != 0 or len(plaintext_block) == 0:
            raise ValueError("Plaintext must be multiple of 16 bytes")

        payload = iv + plaintext_block
        p2 = self.target_user_id if self.target_user_id else 0x01
        sw, ciphertext = self.send_apdu(CLA_PROPRIETARY, INS_ENCRYPT_DATA, key_id, p2, payload, le=0x00)
        if sw == SW_OK:
            return ciphertext
        raise RuntimeError(f"Hardware Encryption failed with SW: 0x{sw:04X}")

    def decrypt_block(self, key_id, iv, ciphertext_block):
        """Decrypt multiple of 16 bytes using Hardware CRYP AES-256-CBC."""
        if len(iv) != 16:
            raise ValueError("IV must be 16 bytes")
        if len(ciphertext_block) % 16 != 0 or len(ciphertext_block) == 0:
            raise ValueError("Ciphertext must be multiple of 16 bytes")

        payload = iv + ciphertext_block
        p2 = self.target_user_id if self.target_user_id else 0x01
        sw, plaintext = self.send_apdu(CLA_PROPRIETARY, INS_DECRYPT_DATA, key_id, p2, payload, le=0x00)
        if sw == SW_OK:
            return plaintext
        raise RuntimeError(f"Hardware Decryption failed with SW: 0x{sw:04X}")

    # --------------------------------------------------------------------------
    # MicroSD File Vault Operations
    # --------------------------------------------------------------------------

    def list_files(self):
        """List files in /ENCRYPTED/ directory on MicroSD card."""
        p2 = self.target_user_id if self.target_user_id else 0x00
        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_LIST_FILES, 0x00, p2, le=0x00)
        files = []
        if sw == SW_OK:
            idx = 0
            while idx < len(data):
                fn_len = data[idx]
                idx += 1
                if idx + fn_len + 4 <= len(data):
                    fname = data[idx:idx+fn_len].decode('utf-8', errors='replace')
                    idx += fn_len
                    size = struct.unpack('>I', data[idx:idx+4])[0]
                    idx += 4
                    files.append((fname, size))
                else:
                    break
        return files

    def write_file_chunk(self, filename, chunk_data, is_first=False):
        """Write chunk of file to MicroSD."""
        fn_bytes = filename.encode('utf-8')
        if len(fn_bytes) > 64:
            raise ValueError("Filename too long")
        p1 = 0x00 if is_first else 0x01
        p2 = self.target_user_id if self.target_user_id else 0x00
        payload = bytes([len(fn_bytes)]) + fn_bytes + chunk_data
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_WRITE_FILE_CHUNK, p1, p2, payload)
        return sw == SW_OK

    def read_file_chunk(self, filename, offset, length):
        """Read chunk of file from MicroSD."""
        fn_bytes = filename.encode('utf-8')
        if len(fn_bytes) > 64:
            raise ValueError("Filename too long")
        p2 = self.target_user_id if self.target_user_id else 0x00
        payload = bytes([len(fn_bytes)]) + fn_bytes + struct.pack('>IH', offset, length)
        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_READ_FILE_CHUNK, 0x00, p2, payload, le=0x00)
        if sw == SW_OK:
            return data
        return None

    def delete_file(self, filename):
        """Delete file from /ENCRYPTED/ on MicroSD."""
        fn_bytes = filename.encode('utf-8')
        p2 = self.target_user_id if self.target_user_id else 0x00
        payload = bytes([len(fn_bytes)]) + fn_bytes
        sw, _ = self.send_apdu(CLA_PROPRIETARY, INS_DELETE_FILE, 0x00, p2, payload)
        return sw == SW_OK

    def compute_hardware_hash_sd_file(self, filename: str) -> str:
        """
        Compute SHA-256 digest of a MicroSD file on-board using STM32 hardware APDU command.
        Returns hex string of the 32-byte digest.
        """
        fn_bytes = filename.encode('utf-8')
        if len(fn_bytes) > 64:
            raise ValueError("Filename too long")
        p2 = self.target_user_id if self.target_user_id else 0x00
        payload = bytes([len(fn_bytes)]) + fn_bytes
        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_COMPUTE_HASH, 0x00, p2, payload, le=0x00)
        if sw == SW_OK and len(data) >= 32:
            return data[:32].hex()
        raise RuntimeError(f"Hardware hash APDU failed for '{filename}', SW=0x{sw:04X}")

    def compute_hardware_hash_local_data(self, data_bytes: bytes) -> str:
        """
        Compute SHA-256 digest of raw payload bytes using STM32 hardware APDU command.
        Returns hex string of the 32-byte digest.
        """
        if len(data_bytes) == 0:
            raise ValueError("Empty data payload")
        sw, data = self.send_apdu(CLA_PROPRIETARY, INS_COMPUTE_HASH, 0x01, 0x00, data_bytes, le=0x00)
        if sw == SW_OK and len(data) >= 32:
            return data[:32].hex()
        raise RuntimeError(f"Hardware hash APDU failed for local payload, SW=0x{sw:04X}")


# ------------------------------------------------------------------------------
# High-Level PKCS#11 API Wrapper Class
# ------------------------------------------------------------------------------

class PKCS11TokenSession:
    """
    Standard PKCS#11 Session Interface mapping to the STM32 PIV Smart Card.
    """
    def __init__(self, client: STM32PivClient):
        self.client = client
        self.is_initialized = False
        self.session_open = False
        self.is_logged_in = False
        self.current_user = None

    def C_Initialize(self):
        if not self.client.is_connected():
            if not self.client.connect():
                return -1
        self.is_initialized = True
        return 0  # CKR_OK

    def C_GetSlotList(self):
        if not self.is_initialized:
            raise RuntimeError("PKCS#11 not initialized")
        return [0]  # Slot 0 = Integrated Token

    def C_GetTokenInfo(self, slot_id=0):
        return {
            "label": "STM32 PIV SmartCard",
            "manufacturerID": "STMicroelectronics",
            "model": "STM32H753-CRYPTO",
            "serialNumber": "H753-PIV-2026",
            "flags": 0x0000040D,  # CKF_RNG | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED
            "ulMaxSessionCount": 1,
            "ulSessionCount": 1 if self.session_open else 0,
            "ulMaxPinLen": 32,
            "ulMinPinLen": 4
        }

    def C_OpenSession(self, slot_id=0):
        self.session_open = True
        self.client.select_piv_aid()
        return 0  # CKR_OK

    def C_Login(self, pin_str, user_type='USER', username=None):
        """
        PKCS#11 C_Login: Authenticate either Admin or Client User.
        Can pass username explicitly, or use standard PIN verification.
        """
        if username and username.lower() not in ('admin', 'so'):
            ok, res = self.client.client_login(username, pin_str)
            if ok:
                self.is_logged_in = True
                self.active_user = res
                return 0  # CKR_OK
            return 0x000000A0  # CKR_PIN_INCORRECT

        # Admin / Security Officer or default PIN
        if self.client.admin_login(pin_str):
            self.is_logged_in = True
            return 0  # CKR_OK

        ok, sw = self.client.piv_verify_pin(pin_str)
        if ok:
            self.is_logged_in = True
            return 0  # CKR_OK

        return 0x000000A0  # CKR_PIN_INCORRECT

    def C_Sign(self, data_bytes):
        """
        PKCS#11 C_Sign: Executes cryptographic challenge-response authentication
        via PIV GENERAL AUTHENTICATE on key 0x9A using hardware AES-256.
        """
        if not self.is_logged_in:
            raise PermissionError("PKCS#11 login required")
        if isinstance(data_bytes, str):
            data_bytes = data_bytes.encode('utf-8')
        ok, resp = self.client.piv_general_authenticate(data_bytes)
        if ok:
            return resp
        raise RuntimeError("C_Sign operation failed")

    def C_Verify(self, data_bytes, signature_bytes):
        """
        PKCS#11 C_Verify: Verifies cryptographic challenge-response signature.
        Returns True if signature is cryptographically valid, False otherwise.
        """
        if not self.is_logged_in:
            raise PermissionError("PKCS#11 login required")
        if isinstance(data_bytes, str):
            data_bytes = data_bytes.encode('utf-8')
        if isinstance(signature_bytes, str):
            signature_bytes = bytes.fromhex(signature_bytes)
        expected_sig = self.C_Sign(data_bytes)
        return secrets.compare_digest(expected_sig, signature_bytes)

    def C_Encrypt(self, key_id, plaintext):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')
        iv = secrets.token_bytes(16)
        # PKCS#7 pad
        pad_len = 16 - (len(plaintext) % 16)
        padded = plaintext + bytes([pad_len] * pad_len)
        ciphertext = self.client.encrypt_block(key_id, iv, padded)
        return iv + ciphertext

    def C_Decrypt(self, key_id, encrypted_data):
        if isinstance(encrypted_data, str):
            encrypted_data = bytes.fromhex(encrypted_data)
        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]
        padded = self.client.decrypt_block(key_id, iv, ciphertext)
        pad_len = padded[-1]
        return padded[:-pad_len]

    def C_Logout(self):
        self.is_logged_in = False
        if self.client and self.client.is_connected():
            try:
                self.client.user_logout()
            except Exception:
                pass
        return 0  # CKR_OK

    def C_CloseSession(self):
        self.session_open = False
        self.is_logged_in = False
        return 0

    def C_Finalize(self):
        self.is_initialized = False
        self.client.disconnect()
        return 0


# ------------------------------------------------------------------------------
# High-Level Hardware Vault Encryption & File Transfer Routines
# ------------------------------------------------------------------------------

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Apply PKCS#7 padding to data buffer."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Remove PKCS#7 padding from data buffer."""
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length: not a multiple of 16")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]


def encrypt_buffer_hw(client: STM32PivClient, key_id: int, plaintext_bytes: bytes) -> bytes:
    """
    Encrypt arbitrary length byte buffer using hardware AES-256-CBC engine.
    Container format: 16B IV + 4B big-endian original length + PKCS#7 padded ciphertext.
    """
    iv = secrets.token_bytes(16)
    padded = pkcs7_pad(plaintext_bytes, 16)
    orig_size = len(plaintext_bytes)

    chunk_size = 224  # 14 AES blocks per APDU (16 + 224 = 240 bytes <= 255)
    ciphertext = b''
    for i in range(0, len(padded), chunk_size):
        block = padded[i:i+chunk_size]
        encrypted_block = client.encrypt_block(key_id, iv, block)
        ciphertext += encrypted_block

    header = iv + struct.pack('>I', orig_size)
    return header + ciphertext


def decrypt_buffer_hw(client: STM32PivClient, key_id: int, vault_bytes: bytes) -> bytes:
    """
    Decrypt hardware AES-256 vault container into plaintext.
    """
    if len(vault_bytes) < 20:
        raise ValueError("Invalid vault container: file size is less than 20-byte header")
    iv = vault_bytes[:16]
    orig_size = struct.unpack('>I', vault_bytes[16:20])[0]
    ciphertext = vault_bytes[20:]

    chunk_size = 224
    padded_plaintext = b''
    for i in range(0, len(ciphertext), chunk_size):
        block = ciphertext[i:i+chunk_size]
        decrypted_block = client.decrypt_block(key_id, iv, block)
        padded_plaintext += decrypted_block

    unpadded = pkcs7_unpad(padded_plaintext, 16)
    return unpadded[:orig_size]


def upload_encrypted_file(client: STM32PivClient, key_id: int, filepath: str, dest_name: str = None) -> str:
    """
    Read local PC file, encrypt with hardware AES-256 key, and write chunks to MicroSD vault.
    """
    with open(filepath, 'rb') as f:
        raw_data = f.read()

    base_name = os.path.basename(filepath)
    if not dest_name:
        dest_name = base_name if base_name.endswith('.enc') else base_name + '.enc'

    vault_bytes = encrypt_buffer_hw(client, key_id, raw_data)

    chunk_size = 180
    is_first = True
    for i in range(0, len(vault_bytes), chunk_size):
        chunk = vault_bytes[i:i+chunk_size]
        ok = client.write_file_chunk(dest_name, chunk, is_first=is_first)
        if not ok:
            raise RuntimeError(f"Failed writing chunk to SD for '{dest_name}'")
        is_first = False

    return dest_name


def download_decrypted_file(client: STM32PivClient, key_id: int, remote_fname: str, remote_size: int, dest_path: str) -> int:
    """
    Download encrypted container from MicroSD vault, decrypt with hardware AES-256 key, and save plaintext.
    """
    vault_bytes = b''
    chunk_size = 180
    offset = 0
    while offset < remote_size:
        req_len = min(chunk_size, remote_size - offset)
        chunk = client.read_file_chunk(remote_fname, offset, req_len)
        if not chunk:
            raise RuntimeError(f"Failed reading chunk from SD card at offset {offset}")
        vault_bytes += chunk
        offset += len(chunk)

    plaintext = decrypt_buffer_hw(client, key_id, vault_bytes)
    with open(dest_path, 'wb') as f:
        f.write(plaintext)
    return len(plaintext)


def download_raw_file(client: STM32PivClient, remote_fname: str, remote_size: int, dest_path: str) -> int:
    """
    Download raw file (e.g. .enc) directly from MicroSD vault to PC without decryption.
    """
    vault_bytes = b''
    chunk_size = 180
    offset = 0
    while offset < remote_size:
        req_len = min(chunk_size, remote_size - offset)
        chunk = client.read_file_chunk(remote_fname, offset, req_len)
        if not chunk:
            raise RuntimeError(f"Failed reading chunk from SD card at offset {offset}")
        vault_bytes += chunk
        offset += len(chunk)

    with open(dest_path, 'wb') as f:
        f.write(vault_bytes)
    return len(vault_bytes)


def upload_raw_bytes_to_sd(client: STM32PivClient, remote_fname: str, data_bytes: bytes) -> bool:
    """
    Write raw unencrypted bytes (e.g. hash file text) directly to MicroSD vault.
    """
    chunk_size = 180
    is_first = True
    for i in range(0, len(data_bytes), chunk_size):
        chunk = data_bytes[i:i+chunk_size]
        ok = client.write_file_chunk(remote_fname, chunk, is_first=is_first)
        if not ok:
            raise RuntimeError(f"Failed writing chunk to SD for '{remote_fname}'")
        is_first = False
    return True
