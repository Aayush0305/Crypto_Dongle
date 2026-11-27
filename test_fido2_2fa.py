"""
test_fido2_2fa.py
-----------------
Automated End-to-End Verification Test for STM32H753 Composite Dongle:
- Interface 0: CCID PIV Smart Card
- Interface 1: FIDO2 HID Authenticator
- Local FIDO2 Server (http://127.0.0.1:5000)
- 2-Factor Authentication gating for client users
- Admin exemption from 2FA
"""

import sys
import time
from datetime import datetime, timedelta

import fido2_server
from piv_pkcs11_client import STM32PivClient, SW_OK, SW_SECURITY_NOT_SAT

SERVER_PORT = 5000
SERVER_URL = f"http://localhost:{SERVER_PORT}"


def main():
    print("=" * 70)
    print("  STM32H753 FIDO2 + CCID COMPOSITE DONGLE 2FA VERIFICATION TEST")
    print("=" * 70)

    # 1. Start background FIDO2 server
    print("\n[STEP 1] Starting background FIDO2 server on port 5000...")
    ok, msg = fido2_server.start_server_thread(port=SERVER_PORT)
    if not ok:
        print(f"FAILED to start server: {msg}")
        return 1
    print(f"SUCCESS: {msg}")
    time.sleep(0.5)

    # 2. Connect to Smart Card (Interface 0)
    print("\n[STEP 2] Connecting to STM32 Smart Card over PC/SC (Interface 0)...")
    client = STM32PivClient(mode='pcsc', verbose=True)
    if not client.connect():
        print("FAILED: Could not connect to smart card reader.")
        fido2_server.stop_server_thread()
        return 1

    try:
        # Select PIV AID
        ok, _ = client.select_piv_aid()
        print(f"PIV AID Select: {'OK' if ok else 'FAILED'}")

        # 3. Test Admin Authentication (NO 2FA REQUIRED FOR ADMIN)
        print("\n[STEP 3] Testing Admin Login (Password Only, 2FA Exempt)...")
        if not client.admin_login("admin123"):
            print("FAILED: Admin login with password failed.")
            return 1
        print("Admin password authenticated.")

        # Admin tries to list keys -> should SUCCEED without 2FA
        sw, keys = client.send_apdu(0x80, 0x44, 0x00, 0x00)
        print(f"Admin list keys SW: 0x{sw:04X}")
        assert sw == SW_OK, f"Expected SW_OK for Admin without 2FA, got 0x{sw:04X}"
        print("SUCCESS: Admin can access keys without 2FA!")

        # 4. Provision a Client User 'test_client'
        print("\n[STEP 4] Provisioning client user 'test_client' on card...")
        client_un = "test_client"
        client_pw = "ClientSecret999!"
        vf = datetime.now().strftime("%Y-%m-%d")
        vt = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")

        ok, user_id = client.add_user(
            user_name=client_un,
            designation="Security Analyst",
            password=client_pw,
            validity_from=vf,
            validity_to=vt,
            office="HQ Security",
            role="Client"
        )
        if not ok:
            # Maybe already exists, find user_id
            users = client.list_users()
            for u in users:
                if u.user_name == client_un:
                    user_id = u.user_id
                    break
        print(f"User '{client_un}' provisioned with User ID: {user_id}")

        # Logout Admin
        client.admin_logout()
        print("Admin session logged out.")

        # 5. Check or Register FIDO2 Credential on Interface 1 + Server
        print("\n[STEP 5] Checking / Registering FIDO2 WebAuthn credential on Interface 1...")
        existing = fido2_server._global_store.get_user_credentials(client_un)
        if not existing:
            ok, cred_id = client.register_fido2_credential(client_un, "Test Client User", SERVER_URL)
            assert ok, f"FIDO2 registration failed: {cred_id}"
            print(f"SUCCESS: FIDO2 credential registered! Credential ID: {cred_id[:24]}...")
        else:
            print(f"SUCCESS: FIDO2 credential already registered for '{client_un}'.")

        # 6. Test Client Login Factor 1 (Password Verification Only)
        print("\n[STEP 6] Testing Client Factor 1 (Password Verification)...")
        ok, user_rec = client.client_login(client_un, client_pw)
        assert ok, f"Client password login failed: {user_rec}"
        print(f"Factor 1 Passed: User '{user_rec.user_name}' password verified.")

        # 7. Verify Card Gating (Attempt key access BEFORE Factor 2)
        print("\n[STEP 7] Verifying 2FA Card Gating (Key access before Factor 2)...")
        sw, _ = client.send_apdu(0x80, 0x44, 0x00, 0x00)
        print(f"List keys response before Factor 2: SW 0x{sw:04X}")
        assert sw == SW_SECURITY_NOT_SAT, f"Expected SW_SECURITY_NOT_SAT (0x6982), but got 0x{sw:04X}!"
        print("SUCCESS: Smart card STRICTLY BLOCKED key access prior to Factor 2 (SW 0x6982)!")

        # 8. Complete Factor 2 (FIDO2 WebAuthn Assertion + APDU 0x28)
        print("\n[STEP 8] Executing Factor 2: FIDO2 WebAuthn authentication via Server...")
        ok, token = client.perform_fido2_2fa(client_un, SERVER_URL)
        assert ok, f"Factor 2 FIDO2 authentication failed: {token}"
        print(f"SUCCESS: Factor 2 completed! 2FA Session Token: {token[:24]}...")

        # 9. Verify Card Operations UNLOCKED
        print("\n[STEP 9] Verifying Card Operations UNLOCKED after 2FA...")
        sw, keys = client.send_apdu(0x80, 0x44, 0x00, 0x00)
        print(f"List keys response after 2FA: SW 0x{sw:04X}")
        assert sw == SW_OK, f"Expected SW_OK after 2FA, got 0x{sw:04X}!"
        print("SUCCESS: Smart card key vault is fully UNLOCKED after 2FA!")

        # Test creating a key in client's vault
        print("\n[STEP 10] Generating private AES-256 key #1 in client vault...")
        ok = client.generate_key(1)
        assert ok, "Failed to generate key #1 in client vault"
        print("SUCCESS: Private AES-256 key #1 generated in client vault!")

        # 10. Test Client Logout Relocks Card
        print("\n[STEP 11] Testing Client Logout relocking...")
        client.user_logout()
        sw, _ = client.send_apdu(0x80, 0x44, 0x00, 0x00)
        print(f"List keys response after logout: SW 0x{sw:04X}")
        assert sw == SW_SECURITY_NOT_SAT, f"Expected 0x6982 after logout, got 0x{sw:04X}"
        print("SUCCESS: User logout immediately relocks the card!")

        print("\n" + "=" * 70)
        print("  ALL 2FA & FIDO2 END-TO-END TESTS PASSED SUCCESSFULLY!")
        print("=" * 70)
        return 0

    finally:
        client.disconnect()
        fido2_server.stop_server_thread()


if __name__ == "__main__":
    sys.exit(main())
