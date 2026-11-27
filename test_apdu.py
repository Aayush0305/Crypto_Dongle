import serial
import time
import sys

def main():
    # Allow passing COM port as argument, e.g.: python test_apdu.py COM4
    port = sys.argv[1] if len(sys.argv) > 1 else 'COM4'
    baud = 115200

    print(f"Connecting to Crypto Dongle on {port}...")
    try:
        ser = serial.Serial(port, baud, timeout=2)
    except Exception as e:
        print(f"Error opening port {port}: {e}")
        print("Please check Device Manager for the correct USB CDC COM port number!")
        return

    time.sleep(1)

    def send_apdu(apdu_bytes, description):
        print(f"\n--- {description} ---")
        print(f"-> Sending APDU:   {apdu_bytes.hex(' ').upper()}")
        ser.write(apdu_bytes)
        resp = ser.read(1024)
        print(f"<- Response RAPDU:  {resp.hex(' ').upper()}")
        if len(resp) >= 2 and resp[-2:] == b'\x90\x00':
            print("Status: SUCCESS (0x9000)")
        else:
            print(f"Status: ERROR or UNEXPECTED STATUS")
        return resp

    # 1. Generate AES-256 Key ID 0x01
    send_apdu(bytes([0x80, 0x40, 0x01, 0x01, 0x00]), "1. Generate AES-256 Key 0x01 inside /KEYS/")

    # 2. List stored keys on SD Card
    send_apdu(bytes([0x80, 0x44, 0x00, 0x00, 0x00]), "2. List Available Key IDs on SD Card")

    # 3. Encrypt 16-byte payload using Key 0x01
    iv = bytes([0x00] * 16)
    plaintext = b"CryptoDongle1234"  # 16 bytes
    enc_resp = send_apdu(bytes([0x80, 0x50, 0x01, 0x01, 32]) + iv + plaintext, "3. Hardware AES-256-CBC Encryption Request")

    # Extract Ciphertext if encryption succeeded
    if len(enc_resp) >= 18 and enc_resp[-2:] == b'\x90\x00':
        ciphertext = enc_resp[:-2]
        # 4. Decrypt payload back using Key 0x01
        dec_resp = send_apdu(bytes([0x80, 0x52, 0x01, 0x01, 32]) + iv + ciphertext, "4. Hardware AES-256-CBC Decryption Request")
        decrypted_payload = dec_resp[:-2] if len(dec_resp) >= 18 else b''
        if decrypted_payload == plaintext:
            print("\n[VERIFICATION SUCCESS] Decrypted payload matches original plaintext!")
        else:
            print("\n[VERIFICATION FAILED] Decrypted payload does not match original plaintext!")

    ser.close()

if __name__ == '__main__':
    main()
