
# Indigenous Secure Storage Dongle with Two-Factor Authentication

This is part of my Dual Degree (Btech + Mtech) project at IITB under prof Udayan Ganguly mentored by Thulasiram Varma.

Crypto Dongle is an indigenous, enterprise-grade hardware security key and cryptographic storage solution developed at **IIT Bombay**, based on the **STM32 NUCLEO-H753ZI** development platform.

The project aims to provide a secure, multifunctional hardware token that combines **PIV-based smart card authentication, FIDO2/WebAuthn authentication, and secure cryptographic storage** in a single USB device.

Designed with Indian government agencies' security requirements in mind, the solution targets **STQC compliance** and aims to provide an indigenous alternative to commercially available hardware security tokens such as SafeNet eToken.

## Key Features

The dongle implements a composite USB device with two independent USB interfaces, enabling multiple authentication mechanisms to operate through a single hardware token.

### 1. PIV Smart Card Interface (USB CCID – Interface 0)

- Implements a **PIV (Personal Identity Verification) Smart Card** interface over USB CCID.
- Designed in accordance with **NIST SP 800-73** specifications.
- Supports smart card-based authentication and cryptographic operations.
- Provides secure storage capabilities beyond conventional PIV smart card functionality.
- Serves as the interface for accessing the dongle's cryptographic vault and secure storage features.

### 2. FIDO2 / CTAP2 Authenticator (USB HID – Interface 1)

- Implements a hardware-based **FIDO2 / CTAP2 authenticator** over USB HID.
- Supports **WebAuthn-based authentication** for passwordless and multi-factor authentication workflows.
- Enables hardware-backed authentication for compatible applications and services.

### 3. Two-Factor Authentication

By integrating PIV smart card functionality and FIDO2 authentication into a single USB device, the dongle provides the foundation for strong multi-factor authentication.

Both USB interfaces can operate independently, allowing applications to leverage either authentication mechanism or combine them to implement two-factor authentication workflows.

### 4. Secure Cryptographic Storage

In addition to its smart card capabilities, the dongle provides secure storage functionality through its CCID interface.

This extends its role beyond a conventional authentication token, making it a unified platform for:

- Hardware-backed authentication.
- Cryptographic key management.
- Secure data storage.


## Hardware Platform

| Component | Specification |
|---|---|
| Development Board | STM32 NUCLEO-H753ZI |
| Microcontroller | STM32H753ZI |
| USB Device Type | Composite USB Device |
| USB Interface 0 | CCID – PIV Smart Card |
| USB Interface 1 | HID – FIDO2 / CTAP2 Authenticator |
| Development Environment | STM32CubeIDE |



## Repository Contents

This repository contains the firmware source code and associated project files required to build and run the secure storage dongle on the **STM32 NUCLEO-H753ZI** development board.
It also  contains code of python GUIs to use the features of the dongle.
The project is structured for development using **STM32CubeIDE**.

## Getting Started

To build and run the firmware:

1. Clone or download this repository.
2. Open **STM32CubeIDE**.
3. Import the project into the STM32CubeIDE. The .project file can be directly opened with STMide.
4. Build the firmware .
5. Flash the generated firmware onto the NUCLEO-H753ZI development board.
6. Connect the board to a host computer and verify the USB CCID and HID interfaces.

For detailed information about the project architecture, firmware functionality, setup instructions, configuration, and usage, refer to:

**[USAGE_GUIDE.md](USAGE_GUIDE.md)**

