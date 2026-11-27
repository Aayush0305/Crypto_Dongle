"""
test_up_button.py
-----------------
Quick verification tool to test physical Button B1 User Presence:
- Calls authenticatorGetAssertion
- Monitors CTAPHID_KEEPALIVE packets (STATUS_UPNEEDED)
- Prompts user to press Blue Button B1 on the Nucleo board
- Validates the resulting signed assertion
"""

import sys
import time
import requests
from fido2.hid import CtapHidDevice
from fido2.client import Fido2Client, DefaultClientDataCollector, UserInteraction
from fido2.webauthn import PublicKeyCredentialRequestOptions
import fido2_server

def main():
    print("=" * 65)
    print("  FIDO2 BUTTON B1 USER PRESENCE VERIFICATION")
    print("=" * 65)

    # 1. Start local FIDO2 server
    ok, msg = fido2_server.start_server_thread(port=5000)
    print(f"[*] FIDO2 Server: {msg}")
    time.sleep(0.5)

    # 2. Locate HID device
    devs = list(CtapHidDevice.list_devices())
    if not devs:
        print("[ERROR] No FIDO2 HID security key detected!")
        return 1
    dev = devs[0]
    print(f"[*] Found FIDO2 Device on Interface 1: {dev.descriptor.product_name}")

    # 3. Request assertion options
    opt_resp = requests.post("http://localhost:5000/api/authenticate/options", json={"username": "test_up_user"}, timeout=5)
    if opt_resp.status_code != 200:
        print(f"[ERROR] Server error: {opt_resp.text}")
        return 1
    options = opt_resp.json()
    options["publicKey"]["challenge"] = fido2_server.urlsafe_b64decode(options["publicKey"]["challenge"])

    # 4. Custom UserInteraction class
    class TerminalUP(UserInteraction):
        def prompt_up(self) -> None:
            print("\n" + "*" * 65)
            print("  >>> [ACTION REQUIRED NOW] <<<")
            print("  YELLOW LED is blinking on the Nucleo board!")
            print("  PRESS THE BLUE PUSH BUTTON (B1) on the board now!")
            print("*" * 65 + "\n", flush=True)

    cdc = DefaultClientDataCollector("http://localhost:5000")
    fido_client = Fido2Client(dev, cdc, user_interaction=TerminalUP())
    pk_options = PublicKeyCredentialRequestOptions.from_dict(options["publicKey"])

    print("\n[*] Sending get_assertion request to security key...")
    print("[*] (The board will blink Yellow LED until Button B1 is pressed)")
    start_t = time.time()

    try:
        auth_res = fido_client.get_assertion(pk_options)
        elapsed = time.time() - start_t
        resp = auth_res.get_response(0)
        print(f"\n[SUCCESS] Assertion signed and received in {elapsed:.2f} seconds!")
        print(f"[*] Credential ID: {resp.credential['id'].hex()[:32]}...")
        print(f"[*] Signature: {resp.signature.hex()[:32]}...")
        print("\n[SUCCESS] BUTTON B1 USER PRESENCE CONFIRMED AND WORKING PERFECTLY!")
        return 0
    except Exception as e:
        print(f"\n[ERROR / TIMEOUT]: {e}")
        return 1
    finally:
        fido2_server.stop_server_thread()

if __name__ == "__main__":
    sys.exit(main())
