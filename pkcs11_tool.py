#!/usr/bin/env python3
"""
pkcs11_tool.py
--------------
Command-line PKCS#11 & PIV Cryptographic Tool for STM32H753 Smart Card.

Supports executing PKCS#11 operations (sign, verify, encrypt, decrypt,
list-keys, gen-key, list-users, info) directly from the terminal for
different provisioned users (Admin or Clients).

Examples:
  # View Token Information
  python pkcs11_tool.py info

  # List Users on Card
  python pkcs11_tool.py list-users

  # Sign Data as User 'alice'
  python pkcs11_tool.py sign -u alice -p alice456 -d "Approved Transaction #9842"

  # Verify Signature as User 'alice'
  python pkcs11_tool.py verify -u alice -p alice456 -d "Approved Transaction #9842" -s 23451bb50686157882581f3bfd640396

  # Sign a File as Admin
  python pkcs11_tool.py sign -u admin -p admin123 --in-file firmware.bin --out-file firmware.sig

  # Verify a File Signature
  python pkcs11_tool.py verify -u admin -p admin123 --in-file firmware.bin --sig-file firmware.sig

  # Encrypt Data with User's Private Key
  python pkcs11_tool.py encrypt -u alice -p alice456 -k 1 -d "Confidential Payload"

  # Decrypt Ciphertext with User's Private Key
  python pkcs11_tool.py decrypt -u alice -p alice456 -k 1 -d <hex_ciphertext>

  # List Keys for User
  python pkcs11_tool.py list-keys -u alice -p alice456

  # Generate New Key for User
  python pkcs11_tool.py gen-key -u alice -p alice456 -k 2
"""

import sys
import os
import argparse
from piv_pkcs11_client import STM32PivClient, PKCS11TokenSession


def get_session(mode='auto', port=None, verbose=False):
    client = STM32PivClient(mode=mode, port=port, verbose=verbose)
    if not client.connect():
        print("[ERROR] Could not connect to STM32 Smart Card / Dongle.", file=sys.stderr)
        print("        Ensure device is plugged into USER USB (CN13).", file=sys.stderr)
        sys.exit(1)
    session = PKCS11TokenSession(client)
    session.C_Initialize()
    session.C_OpenSession(0)
    return client, session


def authenticate(session, username, pin):
    if not pin:
        print("[ERROR] PIN / Password is required (-p or --pin).", file=sys.stderr)
        sys.exit(1)

    rv = session.C_Login(pin, username=username)
    if rv != 0:
        user_display = username if username else 'Admin'
        print(f"[ERROR] Authentication failed for user '{user_display}' (Invalid PIN / Password or blocked account).", file=sys.stderr)
        sys.exit(1)


def cmd_info(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        slots = session.C_GetSlotList()
        info = session.C_GetTokenInfo(slots[0])
        print("=" * 60)
        print("          STM32H753 PKCS#11 TOKEN INFORMATION             ")
        print("=" * 60)
        print(f"  Token Label:          {info['label']}")
        print(f"  Manufacturer:         {info['manufacturerID']}")
        print(f"  Hardware Model:       {info['model']}")
        print(f"  Serial Number:        {info['serialNumber']}")
        print(f"  Token Flags:          0x{info['flags']:08X}")
        print(f"  Active Connection:    {client.active_mode.upper()}")

        # PIV Applet Details
        ok, prop = client.select_piv_aid()
        if ok:
            print(f"  PIV Applet AID:       SELECT OK (TLV: {prop.hex(' ').upper()})")
        sw, chuid = client.piv_get_data(0x5FC102)
        if sw == 0x9000:
            print(f"  PIV CHUID Object:     {len(chuid)} bytes retrieved")
        print("=" * 60)
    finally:
        session.C_CloseSession()
        session.C_Finalize()


def cmd_list_users(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        users = client.list_users()
        print("=" * 70)
        print("               AUTHORIZED SMART CARD USERS                    ")
        print("=" * 70)
        if not users:
            print("  No users found or card uninitialized.")
        for u in users:
            status = "[ACTIVE]" if u.is_valid_now() else "[EXPIRED]"
            print(f"  User #{u.user_id:<2} | {u.user_name:<16} | {u.role:<16} | {status}")
            print(f"           Designation: {u.designation}")
            print(f"           Office:      {u.office}")
            print(f"           Validity:    {u.validity_from} to {u.validity_to}")
            print("  " + "-" * 66)
    finally:
        session.C_CloseSession()
        session.C_Finalize()


def cmd_sign(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        authenticate(session, args.user, args.pin)

        # Get payload
        if args.in_file:
            with open(args.in_file, "rb") as f:
                data = f.read()
        elif args.data:
            data = args.data.encode('utf-8')
        else:
            print("[ERROR] Please specify data to sign (-d 'text' or --in-file path).", file=sys.stderr)
            sys.exit(1)

        sig = session.C_Sign(data)
        sig_hex = sig.hex()

        if args.out_file:
            with open(args.out_file, "wb") as f:
                f.write(sig)
            print(f"[PASS] Signature saved to '{args.out_file}' ({len(sig)} bytes).")
        else:
            print(f"[PASS] C_Sign Succeeded (User: {args.user or 'Admin'})")
            print(f"  Data Length:  {len(data)} bytes")
            print(f"  Signature:    {sig_hex}")
            print(f"  Signature B64: {sig.hex(' ').upper()}")
    finally:
        session.C_Logout()
        session.C_CloseSession()
        session.C_Finalize()


def cmd_verify(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        authenticate(session, args.user, args.pin)

        # Get payload
        if args.in_file:
            with open(args.in_file, "rb") as f:
                data = f.read()
        elif args.data:
            data = args.data.encode('utf-8')
        else:
            print("[ERROR] Please specify data to verify (-d 'text' or --in-file path).", file=sys.stderr)
            sys.exit(1)

        # Get signature
        if args.sig_file:
            with open(args.sig_file, "rb") as f:
                sig_bytes = f.read()
        elif args.sig:
            sig_bytes = bytes.fromhex(args.sig.strip())
        else:
            print("[ERROR] Please specify signature to verify (-s <hex> or --sig-file path).", file=sys.stderr)
            sys.exit(1)

        valid = session.C_Verify(data, sig_bytes)
        if valid:
            print("=" * 60)
            print("  [VALID] Cryptographic Signature Verified Successfully!   ")
            print("=" * 60)
            print(f"  Signer:       {args.user or 'Admin'}")
            print(f"  Payload Size: {len(data)} bytes")
            print(f"  Signature:    {sig_bytes.hex()}")
        else:
            print("=" * 60)
            print("  [FAILED] Signature Verification Failed - Invalid Signature! ")
            print("=" * 60)
            sys.exit(1)
    finally:
        session.C_Logout()
        session.C_CloseSession()
        session.C_Finalize()


def cmd_encrypt(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        authenticate(session, args.user, args.pin)

        if args.in_file:
            with open(args.in_file, "rb") as f:
                data = f.read()
        elif args.data:
            data = args.data.encode('utf-8')
        else:
            print("[ERROR] Please specify data to encrypt (-d 'text' or --in-file path).", file=sys.stderr)
            sys.exit(1)

        ct = session.C_Encrypt(args.key_id, data)

        if args.out_file:
            with open(args.out_file, "wb") as f:
                f.write(ct)
            print(f"[PASS] Ciphertext written to '{args.out_file}' ({len(ct)} bytes).")
        else:
            print(f"[PASS] Hardware AES-256 Encryption Succeeded (Key #{args.key_id})")
            print(f"  Plaintext:    {len(data)} bytes")
            print(f"  Ciphertext:   {ct.hex()}")
    finally:
        session.C_Logout()
        session.C_CloseSession()
        session.C_Finalize()


def cmd_decrypt(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        authenticate(session, args.user, args.pin)

        if args.in_file:
            with open(args.in_file, "rb") as f:
                ct = f.read()
        elif args.data:
            ct = bytes.fromhex(args.data.strip())
        else:
            print("[ERROR] Please specify ciphertext to decrypt (-d <hex> or --in-file path).", file=sys.stderr)
            sys.exit(1)

        pt = session.C_Decrypt(args.key_id, ct)

        if args.out_file:
            with open(args.out_file, "wb") as f:
                f.write(pt)
            print(f"[PASS] Decrypted data written to '{args.out_file}' ({len(pt)} bytes).")
        else:
            print(f"[PASS] Hardware AES-256 Decryption Succeeded (Key #{args.key_id})")
            try:
                text = pt.decode('utf-8')
                print(f"  Plaintext (UTF-8): {text}")
            except Exception:
                print(f"  Plaintext (Hex):   {pt.hex()}")
    finally:
        session.C_Logout()
        session.C_CloseSession()
        session.C_Finalize()


def cmd_list_keys(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        authenticate(session, args.user, args.pin)
        keys = client.list_keys()
        user_name = args.user or 'Admin'
        print(f"Private Keys for User '{user_name}':")
        if not keys:
            print("  No keys found in user vault.")
        for k in keys:
            print(f"  • Key #{k:02d} (0x{k:02X}): AES-256 Hardware Key")
    finally:
        session.C_Logout()
        session.C_CloseSession()
        session.C_Finalize()


def cmd_gen_key(args):
    client, session = get_session(args.mode, args.port, args.verbose)
    try:
        authenticate(session, args.user, args.pin)
        ok = client.generate_key(args.key_id)
        user_name = args.user or 'Admin'
        if ok:
            print(f"[PASS] Generated 256-bit AES Hardware Key #{args.key_id} for user '{user_name}'.")
        else:
            print(f"[FAIL] Could not generate key #{args.key_id} for user '{user_name}'.", file=sys.stderr)
            sys.exit(1)
    finally:
        session.C_Logout()
        session.C_CloseSession()
        session.C_Finalize()


def main():
    parser = argparse.ArgumentParser(
        description="STM32H753 PKCS#11 & PIV Cryptographic Command Line Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python pkcs11_tool.py info
  python pkcs11_tool.py list-users
  python pkcs11_tool.py sign -u alice -p alice456 -d "Approve Document 123"
  python pkcs11_tool.py verify -u alice -p alice456 -d "Approve Document 123" -s <hex>
  python pkcs11_tool.py encrypt -u alice -p alice456 -k 1 -d "My Secret Text"
  python pkcs11_tool.py decrypt -u alice -p alice456 -k 1 -d <hex_ciphertext>
  python pkcs11_tool.py list-keys -u alice -p alice456
  python pkcs11_tool.py gen-key -u alice -p alice456 -k 1
        """
    )

    parser.add_argument("--mode", choices=["auto", "pcsc", "serial"], default="auto",
                        help="Smart card transport mode (default: auto)")
    parser.add_argument("--port", help="Serial COM port (if using serial mode, e.g. COM7)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose APDU logging")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # info
    p_info = subparsers.add_parser("info", help="Display token and slot information")
    p_info.set_defaults(func=cmd_info)

    # list-users
    p_users = subparsers.add_parser("list-users", help="List all users configured on the card")
    p_users.set_defaults(func=cmd_list_users)

    # sign
    p_sign = subparsers.add_parser("sign", help="Execute C_Sign challenge-response")
    p_sign.add_argument("-u", "--user", help="Username (e.g. 'alice' or omit for Admin)")
    p_sign.add_argument("-p", "--pin", required=True, help="User PIN or password")
    p_sign.add_argument("-d", "--data", help="Data string to sign")
    p_sign.add_argument("--in-file", help="Path to input file to sign")
    p_sign.add_argument("--out-file", help="Path to write signature output")
    p_sign.set_defaults(func=cmd_sign)

    # verify
    p_verify = subparsers.add_parser("verify", help="Verify cryptographic signature")
    p_verify.add_argument("-u", "--user", help="Username (e.g. 'alice' or omit for Admin)")
    p_verify.add_argument("-p", "--pin", required=True, help="User PIN or password")
    p_verify.add_argument("-d", "--data", help="Data string to verify")
    p_verify.add_argument("--in-file", help="Path to input file")
    p_verify.add_argument("-s", "--sig", help="Hex-encoded signature string")
    p_verify.add_argument("--sig-file", help="Path to signature file")
    p_verify.set_defaults(func=cmd_verify)

    # encrypt
    p_enc = subparsers.add_parser("encrypt", help="Hardware AES-256 C_Encrypt")
    p_enc.add_argument("-u", "--user", help="Username (e.g. 'alice' or omit for Admin)")
    p_enc.add_argument("-p", "--pin", required=True, help="User PIN or password")
    p_enc.add_argument("-k", "--key-id", type=int, default=1, help="Hardware Key ID (default: 1)")
    p_enc.add_argument("-d", "--data", help="Plaintext string to encrypt")
    p_enc.add_argument("--in-file", help="Path to plaintext file")
    p_enc.add_argument("--out-file", help="Path to save ciphertext")
    p_enc.set_defaults(func=cmd_encrypt)

    # decrypt
    p_dec = subparsers.add_parser("decrypt", help="Hardware AES-256 C_Decrypt")
    p_dec.add_argument("-u", "--user", help="Username (e.g. 'alice' or omit for Admin)")
    p_dec.add_argument("-p", "--pin", required=True, help="User PIN or password")
    p_dec.add_argument("-k", "--key-id", type=int, default=1, help="Hardware Key ID (default: 1)")
    p_dec.add_argument("-d", "--data", help="Hex-encoded ciphertext to decrypt")
    p_dec.add_argument("--in-file", help="Path to ciphertext file")
    p_dec.add_argument("--out-file", help="Path to save decrypted plaintext")
    p_dec.set_defaults(func=cmd_decrypt)

    # list-keys
    p_lkeys = subparsers.add_parser("list-keys", help="List user's private hardware keys")
    p_lkeys.add_argument("-u", "--user", help="Username (e.g. 'alice' or omit for Admin)")
    p_lkeys.add_argument("-p", "--pin", required=True, help="User PIN or password")
    p_lkeys.set_defaults(func=cmd_list_keys)

    # gen-key
    p_gkey = subparsers.add_parser("gen-key", help="Generate new private hardware key for user")
    p_gkey.add_argument("-u", "--user", help="Username (e.g. 'alice' or omit for Admin)")
    p_gkey.add_argument("-p", "--pin", required=True, help="User PIN or password")
    p_gkey.add_argument("-k", "--key-id", type=int, default=1, help="Key ID (1..16, default: 1)")
    p_gkey.set_defaults(func=cmd_gen_key)

    args = parser.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
