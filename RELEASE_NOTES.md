# Release Notes: Version 4.1.0 - USB Composite CCID + FIDO2 Hardening & Enumeration Fixes

**Target Hardware**: STM32 Nucleo-H753ZI (`NUCLEO-H753ZI`, ARM Cortex-M7 @ 480 MHz)  
**Release Tag**: `v4.1.0` / `Crypto_Dongle_sept13_v4`  
**Date**: September 13, 2026  
**Build Artifacts**: 
- `Debug/Crypto_Dongle_H753.elf`
- `Debug/Crypto_Dongle_H753.bin`
- `Debug/Crypto_Dongle_H753.hex`

---

## 1. Executive Summary

Version 4.1.0 is a critical hardware reliability and USB driver hardening release for the STM32H753ZI Dual FIDO2 & PIV CCID Smart Card HSM token. This release resolves fundamental USB enumeration and interrupt conflicts that prevented Windows from recognizing the device as a Smart Card reader and FIDO authenticator.

All USB descriptors, interrupt handlers, clock initialization routines, and multi-user storage fallback mechanisms have been stabilized and validated against Windows 10/11 PnP and the Microsoft Smart Card Resource Manager.

---

## 2. Key Bugs Resolved & Enhancements

### A. USB Descriptor Flash-Write HardFault Elimination (`usbd_composite.c`)
- **Problem**: The USB composite configuration descriptor `s_composite_cfg_desc` was declared with `static const uint8_t`, placing it into Flash memory (`.rodata` at `0x0800xxxx`). During enumeration, ST's USB device core library (`usbd_ctlreq.c:480`) unconditionally mutates `pbuf[1] = USB_DESC_TYPE_CONFIGURATION`. Writing to Flash via standard store instructions immediately triggered a BusFault / HardFault exception on ARM Cortex-M7, killing USB enumeration before Windows could read device capabilities.
- **Resolution**: Removed `const` qualifier from `s_composite_cfg_desc`, ensuring the descriptor resides in RAM where byte 1 can be dynamically updated by the ST USB library without memory faults.

### B. High-Priority Interrupt Deadlock Elimination (`apdu_protocol.c`, `ctaphid.c`)
- **Problem**: `USBD_COMPOSITE_Init()` runs inside `OTG_FS_IRQHandler` at priority 0 (highest NVIC priority). It called `APDU_Init()` -> `UserDB_Init()` -> `f_opendir()` and `CTAPHID_Init()` -> `FIDO_LoadCredentials()` -> `f_open()`. Executing SPI/FatFs driver calls with `HAL_Delay()` timeouts inside a priority 0 ISR starved the `SysTick` timer interrupt (priority 15), freezing `HAL_GetTick()` and locking the MCU into an unrecoverable infinite loop.
- **Resolution**: Stripped all blocking disk I/O and FatFs calls from `APDU_Init()` and `CTAPHID_Init()`. The USB ISR now only initializes RAM structures and endpoint state. All MicroSD operations are safely executed in thread mode during boot.

### C. Boot Initialization Sequence Reordering (`main.c`)
- **Problem**: `MX_USB_DEVICE_Init()` was called before peripheral LEDs, COM1 UART logging, AES hardware tests, and MicroSD FatFs initialization. The token attempted to handshake over USB before storage and encryption engines were online.
- **Resolution**: Reordered boot sequence so that COM1 (115200 baud), hardware AES-256-CBC engine verification, and MicroSD storage verification run first. `MX_USB_DEVICE_Init()` is called only when the system is completely initialized and ready to service host USB transfers.

### D. Multi-User Database RAM Fallback (`main.c`, `apdu_protocol.c`)
- **Problem**: If the MicroSD card was uninserted or failed to mount, the device returned early and left user records uninitialized.
- **Resolution**: Added automatic in-RAM fallback in `Storage_Init_And_Verify()`. Even if no SD card is present, the default Administrator account (`admin` / `admin123`) is provisioned in memory with 5 PIN retries, allowing the PIV smartcard reader to operate in RAM-backed mode.

### E. Resilient Dual-Clock Initialization with HSI Fallback (`main.c`)
- **Problem**: New STM32 Nucleo boards may have open solder bridges (`SB149`) or lack an 8 MHz MCO clock from ST-LINK, causing `HSEState = RCC_HSE_BYPASS` to time out and trap in `Error_Handler()`.
- **Resolution**: Implemented automatic fallback to the internal 64 MHz high-speed oscillator (HSI) if HSE bypass fails. Configures PLL1 with `PLLM=4, PLLN=12, PLLQ=4` to generate the precise 48.000 MHz clock required for USB OTG_FS, ensuring reliable boot across all hardware revisions.

---

## 3. Verified Windows Driver Stack Status

| Interface | Device Class | Driver Name | Device Manager Status |
| :--- | :--- | :--- | :--- |
| **IF0 (CCID)** | `SmartCardReader` | `Microsoft Usbccid Smartcard Reader (WUDF)` | **OK** (`CM_PROB_NONE`) |
| **IF1 (FIDO2)** | `HIDClass` | `HID-compliant fido` | **OK** (`CM_PROB_NONE`) |
| **Device** | `USB` | `USB Composite Device` (`VID: 0x0483, PID: 0x0407`) | **OK** (`CM_PROB_NONE`) |
| **SCard Manager** | Smart Card | NIST SP 800-73 [PIV] Identity Device | **Status: The card is available for use** |

---

## 4. Flashing & Deployment Instructions

### Via PowerShell (ST-LINK CLI)
```powershell
& "C:\ST\STM32CubeIDE_2.2.0\STM32CubeIDE\plugins\com.st.stm32cube.ide.mcu.externaltools.cubeprogrammer.win32_2.2.500.202603051304\tools\bin\STM32_Programmer_CLI.exe" -c port=SWD -w "Debug\Crypto_Dongle_H753.elf" -v -rst
```

### Hardware Setup
- **`CN1` (Top Micro-USB)**: Connect to PC for programming / ST-LINK COM port.
- **`CN13` (Bottom Micro-AB)**: Connect to PC with data cable for CCID Smart Card & FIDO2 operation.
