# STM32H753 Crypto Dongle - Complete Project & Usage Guide

## 1. Project Overview & Architecture

The **STM32H753 Crypto Dongle** is an enterprise-grade hardware security key and cryptographic vault built on the **NUCLEO-H753ZI** development platform. It integrates:
- **NIST SP 800-73 compliant PIV Smart Card** over USB CCID (Interface 0).
- **FIDO2 / CTAP2 WebAuthn Hardware Authenticator** over USB HID (Interface 1).
- **Onboard Hardware AES-256 Engine** (STM32 hardware CRYP peripheral) for sub-millisecond encryption and decryption.
- **Removable MicroSD Storage Vault** interfaced via SPI1 and FatFS, implementing multi-user cryptographic isolation.
- **Physical User Presence (UP) Verification** using the onboard Blue Push Button and Yellow LED indicator.
- **Application & Web Portal Hardware Binding** with real-time mid-session disconnect protection.

---

## 2. NUCLEO-H753ZI Pinout & MicroSD SPI Connection

The storage core uses **SPI1** in full-duplex master mode with software Chip Select (CS) management to interface an external MicroSD card adapter.

### 2.1 Hardware Connection Table

| MicroSD Module Pin | Signal Name | MCU Pin | NUCLEO-144 Arduino Header (Zio) | NUCLEO-144 Morpho Header | Description / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CS** | `SD_CS` | **PB7** | **CN9 Pin 1 (D0 / RX)** | **CN11 Pin 21** | Active-low Chip Select (Configured in `main.h` / `gpio.c`) |
| **SCK / CLK** | `SPI1_SCK` | **PA5** | **CN10 Pin 6 (D13)** | **CN11 Pin 11** | SPI Clock (~750 kHz init, high-speed read/write) |
| **MISO / DO** | `SPI1_MISO`| **PA6** | **CN10 Pin 5 (D12)** | **CN11 Pin 13** | SPI Master In / Slave Out (Data from Card) |
| **MOSI / DI** | `SPI1_MOSI`| **PB5** | **CN10 Pin 4 (D11)** | **CN12 Pin 9** | SPI Master Out / Slave In (Data to Card) |
| **VCC** | `+3.3V` or `+5V`| — | **CN7 Pin 4 (+3.3V)** or **CN7 Pin 5 (+5V)** | **CN11 Pin 16 (+3.3V)** / **CN11 Pin 18 (+5V)** | Use +3.3V for raw SD breakout; +5V if module has 3.3V LDO |
| **GND** | `GND` | — | **CN7 Pin 6/7** or **CN10 Pin 7** | **CN11 Pin 8, 20, 22** or **CN12 Pin 8, 12** | Common Ground |

> [!NOTE]
> **Chip Select Pin (PB7 vs PB6)**:
> In the compiled C firmware (`Core/Inc/main.h` and `Core/Src/gpio.c`), the Chip Select pin is assigned to **PB7** (`SD_CS_Pin = GPIO_PIN_7`, `SD_CS_GPIO_Port = GPIOB`). 
> In the STM32CubeMX graphical `.ioc` file, PB6 was labeled `SD_CS`. Always wire the CS line to **PB7 (CN9 Pin 1 / D0)** for the current firmware build. If you ever rewire or regenerate code with PB6, use **CN9 Pin 2 (D1)**.

### 2.2 MicroSD Wiring Diagram (ASCII)

```
        MicroSD Breakout Module                       NUCLEO-H753ZI Board
      +-------------------------+                   +----------------------+
      | [VCC] ------------------+-----------------> | CN7 Pin 4 (+3.3V)    |
      | [GND] ------------------+-----------------> | CN7 Pin 6 (GND)      |
      | [CS]  ------------------+-----------------> | CN9 Pin 1 (PB7 / D0) |
      | [MOSI/DI] --------------+-----------------> | CN10 Pin 4 (PB5 / D11)|
      | [SCK/CLK] --------------+-----------------> | CN10 Pin 6 (PA5 / D13)|
      | [MISO/DO] --------------+-----------------> | CN10 Pin 5 (PA6 / D12)|
      +-------------------------+                   +----------------------+
```

### 2.3 MicroSD Card Preparation
1. Format a standard MicroSD or MicroSDHC card (up to 32 GB) with **FAT32** file system (allocation unit size: 4096 or 32K).
2. Insert the card into the module prior to powering on the board.
3. On first boot, the firmware initializes FatFS and automatically creates the required directory tree:
   - `/KEYS/`: Cryptographic key slots (AES-256 binary keys).
   - `/ENCRYPTED/`: Hardware-encrypted files and vaults.
   - `/SYSTEM/`: Multi-user database (`users.dat`) and PIV metadata.

---

## 3. Board USB Connectors, Buttons & LEDs

The NUCLEO-144 board features two USB connectors and several on-board peripherals:

### 3.1 USB Ports
1. **User USB Micro-AB Connector (`CN13`)**:
   - Connected to STM32 OTG_FS (`PA11` USB_DM, `PA12` USB_DP).
   - **MANDATORY CONNECTION**: This is the Crypto Dongle interface. Plug a micro-USB cable from `CN13` to your PC.
   - Enumerates as the **STM32 PIV & FIDO2 Security Key** (Composite CCID + HID).
2. **ST-LINK Micro-USB Connector (`CN1`)**:
   - Supplies power to the board and connects to the onboard ST-LINK V3 debugger.
   - Enumerates as an ST-LINK Virtual COM Port (VCP) mapped to `USART3` (`PD8 TX`, `PD9 RX`) at **115200 baud, 8-N-1**.
   - Optional but recommended for viewing live firmware diagnostic logs (`printf`).

### 3.2 User Button & LEDs
- **Blue Push Button (`B1` / `PC13`)**:
  - Used for **User Presence (UP)** verification during FIDO2 WebAuthn authentication.
- **Yellow LED (`LD2` / `PE1`)**:
  - **User Presence Alert**: Blinks rapidly when a WebAuthn authentication request is waiting for you to physically press the Blue Button.
- **Green LED (`LD1` / `PB0`)**:
  - Lights up when hardware AES-256 self-test passes and indicates successful cryptographic transactions.
- **Red LED (`LD3` / `PB14`)**:
  - Lights up on hardware error (e.g., CRYP engine error, MicroSD mount failure, or authentication lockout).

---

## 4. Windows Environment Setup & Dependency Installation

### 4.1 Automated One-Click Installation
You can check and install all required Python dependencies with either script:

**Option A: Command Prompt / Windows Explorer (Double-Click)**
```cmd
install_dependencies.bat
```

**Option B: PowerShell**
```powershell
powershell -ExecutionPolicy Bypass -File .\install_dependencies.ps1
```

Both scripts perform the following checks automatically:
1. Validates Python 3.9+ is installed and present in `PATH`.
2. Validates and bootstraps `pip`.
3. Verifies that the Windows Smart Card Service (`SCardSvr`) is active (starts it if stopped).
4. Installs and verifies the required packages from `requirements.txt`:
   - `pyscard`: Windows PC/SC CCID Smart Card subsystem wrapper.
   - `pyserial`: Serial communication for CDC fallback & diagnostics.
   - `fido2`: python-fido2 library for CTAP2 & WebAuthn authenticator/server.
   - `requests`: HTTP client for local server APIs.
   - `openpyxl`: Excel database synchronization (`dongle_clients.xlsx`).
   - `cryptography`: Cryptographic primitives and PKCS padding.

### 4.2 Manual Installation (Alternative)
```bash
python -m pip install -r requirements.txt
```

> [!IMPORTANT]
> **Windows Smart Card Service (`SCardSvr`)**:
> On Windows, smart card applications require the built-in `SCardSvr` service. If your dongle is not detected by `pyscard`, open Command Prompt as Administrator and run:
> ```cmd
> net start SCardSvr
> ```

---

## 5. How to Run Every Application in the Project

```
+-----------------------------------------------------------------------------------+
|                                 APPLICATION MAP                                   |
+---------------------------+-------------------------------------------------------+
| File                      | Description & Role                                    |
+---------------------------+-------------------------------------------------------+
| admin_manager.py          | Primary Admin GUI (User provisioning, vault, ledger)  |
| client_manager.py         | Client 2FA GUI (Personal vault, local file crypto)    |
| fido2_server.py           | Local WebAuthn authentication server & demo portal    |
| secure_notepad.py         | Hardware-locked desktop text editor                   |
| secure_iitb_portal.py     | Hardware-locked academic web portal (localhost:5050)  |
| pkcs11_tool.py            | Full-featured PKCS#11 / PIV command-line utility      |
| test_fido2_2fa.py         | End-to-end automated 2FA verification test            |
| test_up_button.py         | Physical button (B1) user presence test               |
| test_apdu.py              | Low-level APDU serial loopback test                   |
+---------------------------+-------------------------------------------------------+
```

---

### 5.1 Admin Management System (`admin_manager.py`)

The Admin Management application is the central administrative console for provisioning users, auditing the smart card, managing hardware AES keys, and synchronizing user rosters with Excel.

#### How to Run:
```cmd
python admin_manager.py
```

#### Step-by-Step Workflow:
1. **Dongle Connection**:
   - Plug the STM32 board into the PC via **User USB (`CN13`)**.
   - The application automatically detects the insertion event (hotplug monitoring).
2. **Admin Authentication**:
   - A login dialog appears.
   - Default Admin PIN: **`admin123`**.
3. **User Provisioning & Multi-User Management**:
   - Navigate to the **User Management** tab.
   - View currently provisioned users on the smart card.
   - Click **Add User** to provision a new user:
     - Username (e.g. `alice`)
     - Designation (e.g. `Senior Researcher`)
     - Department / Office (e.g. `EE Dept`)
     - Role (`Standard User` or `Admin` only)
     - Validity Range (`YYYY-MM-DD` to `YYYY-MM-DD`)
     - Initial Password / PIN
4. **Excel Ledger Synchronization (`dongle_clients.xlsx`)**:
   - Click **Export to Excel** to export the entire on-card user registry into formatted Excel sheets.
   - Click **Sync from Excel** to batch-provision or update multiple users directly from `dongle_clients.xlsx`.
5. **MicroSD Storage Vault & AES Crypto**:
   - Upload any file from your PC to the dongle: it is encrypted on-the-fly using the hardware AES-256 engine before being stored on the MicroSD card.
   - Download encrypted files: decrypted automatically by hardware on read.
6. **APDU Console**:
   - Send raw ISO 7816-4 APDU commands directly to the card with real-time response parsing (`SW=9000`).

---

### 5.2 Client Application (`client_manager.py`)

The Client Application is the dedicated personal portal for cardholders and end-users. It enforces complete user isolation: clients can only see their own keys (`/KEYS/U<id>/`) and private vault files (`/ENCRYPTED/U<id>/`).

#### How to Run:
```cmd
python client_manager.py
```

#### Mandatory 2-Factor Authentication (2FA) Workflow:
When the client application opens with the dongle connected:
1. **Factor 1 (Password Verification)**:
   - Enter your assigned Username (e.g., `Aayush` or `Alice`) and Password.
   - The password is authenticated against the card's internal database via `USER_VERIFY` (INS `0x26`).
2. **Factor 2 (FIDO2 Hardware User Presence)**:
   - The application prompts for FIDO2 hardware confirmation.
   - **Look at the Nucleo Board**: The **Yellow LED (`LD2`)** will begin blinking!
   - **Press the Blue Push Button (`B1`)** on the board.
   - Once pressed, a signed WebAuthn assertion is validated, a 32-byte 2FA session token is issued, and the main dashboard unlocks.
3. **Client Dashboard Features**:
   - **Cardholder Profile**: View user ID, designation, office, validity dates, and remaining PIN retry counter.
   - **Change PIN**: Change your personal password stored in the hardware dongle.
   - **Private File Vault**: Upload files to your personal encrypted storage on the MicroSD card or download and decrypt them.
   - **Local File Encryptor / Decryptor**: Encrypt or decrypt local PC files directly through the dongle's hardware AES-256 engine.
   - **App Launcher**: One-click launch for hardware-bound applications (**Secure Notepad** and **IITB Portal**).

---

### 5.3 Local FIDO2 WebAuthn Server & Demo Portal (`fido2_server.py`)

A standalone local WebAuthn relying party server and responsive HTML5 web portal styled with official **IIT Bombay Department of Electrical Engineering** crest, colors, and security watermark.

#### How to Run:
```cmd
# Default port 5000
python fido2_server.py

# Or specify custom port
python fido2_server.py 8080
```

#### Using the Web Portal:
1. Open your browser and navigate to: **`http://localhost:5000`**
2. **Register a Security Key**:
   - Enter a username and click **Register Token**.
   - Your browser prompts for security key access.
   - When the **Yellow LED blinks**, press the **Blue Button (B1)** on the board.
   - Credential public key is saved into `fido2_credentials.json`.
3. **Authenticate**:
   - Click **Authenticate**.
   - Press the **Blue Button (B1)** when prompted.
   - Authenticated session verified!

---

### 5.4 Hardware-Bound Secure Notepad (`secure_notepad.py`)

A desktop text editor protected by physical hardware dongle binding with custom icon and direct launcher.

#### Direct Desktop / Folder Launch (No need to open Client Manager):
You can open Secure Notepad directly by either:
- **Double-clicking `Secure Notepad.lnk`** directly in the project folder (shows the custom Secure Notepad icon in Windows Explorer).
- **Double-clicking `Launch_Secure_Notepad.bat`** in the project folder.
- Or running via terminal:
  ```cmd
  python secure_notepad.py
  ```

#### Security Mechanisms:
1. **Hardware Presence Gate**: The application will not open unless the STM32 dongle is physically connected.
2. **User Authentication Modal**: Prompts for your dongle username and password.
3. **Hardware Encrypted Save**: Files saved via the editor can be encrypted using the dongle's hardware keys.
4. **Mid-Session Pull Protection**: A background thread polls dongle presence every 500ms. If the dongle is removed from the USB port, the application immediately clears memory and closes itself.

---

### 5.5 IIT Bombay Secure Academic & Research Portal (`secure_iitb_portal.py`)

A web-based portal showcasing hardware-token-authenticated access for the **Department of Electrical Engineering (EE)** with auto-session revocation on unplug.

#### How to Run:
```cmd
python secure_iitb_portal.py
```

#### Using the Portal:
1. Open your browser to: **`http://localhost:5050`**
2. The login gateway requires:
   - STM32 Dongle physically plugged in.
   - Valid user credentials verified directly through the smart card APDU layer.
3. Once logged in, explore EE department resources:
   - **VLSI & Hardware Cryptographic Accelerators** (ASIC/FPGA cryptographic primitives)
   - **Embedded Systems & HSM Lab** (STM32H753 hardware CRYP engine)
   - **EE Logic Analyzer & Silicon Testbed** (Side-channel analysis)
   - **EE701 / EE603 Cryptographic Hardware Lab & Grading Database**
4. **Test Disconnect Protection**: Unplug the dongle while viewing the portal. Within 1-2 seconds, the heartbeat will detect absence, terminate the session, and lock the portal.

---

### 5.6 PKCS#11 CLI Cryptographic Tool (`pkcs11_tool.py`)

A powerful command-line interface for performing PKCS#11 v2.40 cryptographic operations directly against the STM32 hardware token.

#### Command Reference & Examples:

```bash
# 1. Display token & hardware slot information
python pkcs11_tool.py info

# 2. List all provisioned users on the token
python pkcs11_tool.py list-users

# 3. List cryptographic keys for a user
python pkcs11_tool.py list-keys -u alice -p alice456

# 4. Generate a new hardware AES-256 key (e.g. Key ID 2)
python pkcs11_tool.py gen-key -u alice -p alice456 -k 2

# 5. Encrypt data with user's hardware key
python pkcs11_tool.py encrypt -u alice -p alice456 -k 1 -d "Confidential Payload"

# 6. Decrypt data with user's hardware key
python pkcs11_tool.py decrypt -u alice -p alice456 -k 1 -d <hex_ciphertext>

# 7. Create a digital signature / MAC as Admin
python pkcs11_tool.py sign -u admin -p admin123 -d "Approved Transfer #4092"

# 8. Sign a binary file (e.g., firmware)
python pkcs11_tool.py sign -u admin -p admin123 --in-file firmware.bin --out-file firmware.sig

# 9. Verify a binary file signature
python pkcs11_tool.py verify -u admin -p admin123 --in-file firmware.bin --sig-file firmware.sig
```

---

### 5.7 Test & Verification Scripts

#### 1. FIDO2 2FA End-to-End Verification (`test_fido2_2fa.py`)
Tests both USB interfaces simultaneously (CCID on Interface 0 and FIDO2 on Interface 1), validating that client operations remain strictly blocked until Factor 2 (FIDO2 assertion) is satisfied, while Admin is exempt.
```cmd
python test_fido2_2fa.py
```

#### 2. User Presence Physical Button Test (`test_up_button.py`)
Triggers a WebAuthn assertion, blinks the Yellow LED on the board, and waits for you to press the physical Blue Button (B1).
```cmd
python test_up_button.py
```

#### 3. Low-Level Serial APDU Test (`test_apdu.py`)
Performs a direct loopback test over the USB CDC Virtual COM port (generates key, encrypts, decrypts, and validates payload integrity).
```cmd
# Usage: python test_apdu.py <COM_PORT>
python test_apdu.py COM7
```

---

## 6. Summary of Default Credentials & Configuration

| Account | Default Username | Default Password | Role | 2FA Required? | Storage Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `admin123` | Administrator | No (Password only) | Global access (`/KEYS/`, `/ENCRYPTED/`) |
| **Client 1** | `Aayush` | *(Set on card)* | Standard User | **Yes** (Password + Button B1) | Isolated (`/KEYS/U2/`, `/ENCRYPTED/U2/`) |
| **Client 2** | `Alice` | *(Set on card)* | Standard User | **Yes** (Password + Button B1) | Isolated (`/KEYS/U3/`, `/ENCRYPTED/U3/`) |

---

## 7. Troubleshooting & FAQ

### Q1: "Could not connect to smart card reader" or "No smart card found"
- Ensure the USB cable is plugged into **User USB (`CN13`)**, NOT only ST-LINK (`CN1`).
- Check that the Windows Smart Card service is running: `net start SCardSvr`.
- Open Windows Device Manager: under "Smart card readers", you should see **Microsoft Usbccid Smartcard Reader (WUDF)**.
- If using serial mode, verify the COM port number in Device Manager and supply it via `--port` or in the GUI settings.

### Q2: FatFs f_mount failed with code 1 or 3 (SD Card Error)
- Check the SPI wiring against the table in Section 2.
- Verify Chip Select is connected to **PB7 (CN9 Pin 1 / D0)**.
- Ensure the MicroSD card is formatted as **FAT32** with an MBR partition table.
- Verify supply voltage: standard SD breakout boards with an onboard AMS1117 regulator require **+5V (CN7 Pin 5)**; simple passive breakout boards require **+3.3V (CN7 Pin 4)**.

### Q3: FIDO2 User Presence Timeout / Button B1 Not Working
- When an authentication assertion is requested, the **Yellow LED (`LD2`)** will blink.
- You must press the **Blue Button (`B1`)** while the LED is blinking (default timeout is 15–30 seconds).
- Ensure the button jumper/connection on the Nucleo board has not been modified (User Button B1 is mapped to `PC13`).

### Q4: Excel synchronization error
- Ensure `dongle_clients.xlsx` is not currently locked or open in Microsoft Excel when running **Export to Excel** or **Sync from Excel**.

### Q5: "Users lost after moving the dongle to another PC"
- All user profiles and passwords are stored directly on the MicroSD card under `/SYSTEM/USERS.DAT`.
- When moving the dongle to a different PC, open `admin_manager.py` on the second PC. Click **Refresh Users List** (`↻ Refresh Users`).
- The Admin Console immediately queries the smart card (`list_users()`) over USB CCID, loads all stored users, and automatically generates/updates the local `dongle_clients.xlsx` on the second PC.
- Make sure the MicroSD card SPI connections are firmly connected and the SD card is properly inserted.

### Q6: "FIDO2 USB HID security key interface not found" on Windows
- **Why it occurs**: Windows 10 (since 1903) and Windows 11 block non-elevated user-mode applications from accessing raw FIDO USB HID endpoints (`0xF1D0`) directly via `CreateFile` without Administrator privileges.
- **Solution 1 (Recommended)**: Click **"🌐 Open Browser Portal"** in the Add User / Provision dialog, or visit **`http://localhost:5000/?user=<username>`**. Browsers call the Windows native WebAuthn API (`webauthn.dll`) with full OS approval.
- **Solution 2 (Run as Administrator)**: Right-click your command prompt or PowerShell and select **Run as Administrator** before executing `python admin_manager.py`. This grants direct raw CTAP USB HID access.

---

## 8. FIDO2 Credentials File (`fido2_credentials.json`) & Public Key Structure

The WebAuthn / FIDO2 server (`fido2_server.py`) stores registered user credentials in `fido2_credentials.json`.

### 8.1 File Format

Each provisioned user entry contains the user handle, sign count, and hex-encoded `cred_data`:

```json
{
  "hari": {
    "user_handle": "...",
    "cred_data": "000000000000000000000000000000000020d788c46e35f78c603a8573b7a827246e5a86bbb78b111e527fcb50812eb05331a501020326200121582014dd75f5c6da0bc7462169d18b0ba6125c42eb3793d988d599c80d6923da8fab225820b3246732a9e88c215c1e32a213021a6249eeb2ffbe28c6473ff3ccef187a3663",
    "sign_count": 0
  }
}
```

---

### 8.2 Hex Payload Breakdown (`cred_data`)

The `cred_data` field represents standard W3C WebAuthn **`AttestedCredentialData`**:

| Byte Range | Length | Field | Example Hex Value | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Bytes 0–15** | 16 B | **AAGUID** | `00000000000000000000000000000000` | Authenticator Attestation GUID (zeroed for self-attestation) |
| **Bytes 16–17** | 2 B | **Credential ID Length** | `0020` | `32` bytes length (`0x0020`) |
| **Bytes 18–49** | 32 B | **Credential ID** | `d788c46e35f78c603a8573b7a827246e5a86bbb78b111e527fcb50812eb05331` | Unique credential identifier generated during registration |
| **Bytes 50+** | Variable | **Public Key (COSE_Key)** | `a5010203262001215820...` | CBOR-encoded COSE Elliptic Curve Public Key |

---

### 8.3 Public Key Decoding (CBOR / COSE Format)

FIDO2 authenticators store public keys as **COSE_Key** maps (RFC 8152 CBOR structure):

- **CBOR Map Header**: `a5` (Map with 5 key-value pairs)
  1. **`1` (`kty` / Key Type)**: `2` (`EC2` — Elliptic Curve)
  2. **`3` (`alg` / Algorithm)**: `-7` (`ES256` — ECDSA with SHA-256)
  3. **`-1` (`crv` / Curve)**: `1` (`P-256` / `secp256r1` / `NIST P-256`)
  4. **`-2` (`x` / X-Coordinate)**: 
     `14dd75f5c6da0bc7462169d18b0ba6125c42eb3793d988d599c80d6923da8fab`
  5. **`-3` (`y` / Y-Coordinate)**: 
     `b3246732a9e88c215c1e32a213021a6249eeb2ffbe28c6473ff3ccef187a3663`

---

### 8.4 Extracted SEC1 Uncompressed EC Public Key

To convert the COSE coordinates into standard SEC1 uncompressed public key format (`0x04` + X + Y):

```text
04
14dd75f5c6da0bc7462169d18b0ba6125c42eb3793d988d599c80d6923da8fab
b3246732a9e88c215c1e32a213021a6249eeb2ffbe28c6473ff3ccef187a3663
```

**Full 65-Byte SEC1 Hex Public Key**:
`0414dd75f5c6da0bc7462169d18b0ba6125c42eb3793d988d599c80d6923da8fabb3246732a9e88c215c1e32a213021a6249eeb2ffbe28c6473ff3ccef187a3663`

