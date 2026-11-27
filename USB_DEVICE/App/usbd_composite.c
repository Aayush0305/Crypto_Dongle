/**
  ******************************************************************************
  * @file    usbd_composite.c
  * @brief   USB Composite Device Class (CCID Smart Card + FIDO2 CTAPHID).
  ******************************************************************************
  */

#include "usbd_composite.h"
#include "apdu_protocol.h"
#include "ctaphid.h"
#include "usbd_ctlreq.h"
#include <stdio.h>

/* CCID Header Offset constants */
#define CCID_OFFSET_MSG_TYPE         0U
#define CCID_OFFSET_LENGTH           1U
#define CCID_OFFSET_SLOT             5U
#define CCID_OFFSET_SEQ              6U
#define CCID_HEADER_SIZE             10U

#define PC_TO_RDR_ICC_POWER_ON       0x62U
#define PC_TO_RDR_ICC_POWER_OFF      0x63U
#define PC_TO_RDR_GET_SLOT_STATUS    0x65U
#define PC_TO_RDR_XFR_BLOCK          0x6FU
#define PC_TO_RDR_GET_PARAMETERS     0x6CU
#define PC_TO_RDR_RESET_PARAMETERS   0x6DU
#define PC_TO_RDR_SET_PARAMETERS     0x61U

#define RDR_TO_PC_DATA_BLOCK         0x80U
#define RDR_TO_PC_SLOT_STATUS        0x81U
#define RDR_TO_PC_PARAMETERS         0x82U
#define CCID_CMD_STATUS_TIME_EXTENSION 0x80U

/* ISO 7816-3 T=1 ATR */
static const uint8_t s_piv_atr[23] = {
  0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE,
  0x15, 0x80, 0x31, 0x80, 0x65, 0xB0, 0x83, 0x11,
  0x00, 0xC8, 0x83, 0x00, 0x90, 0x00, 0x18
};

/* FIDO Alliance CTAPHID Report Descriptor (34 bytes) */
__ALIGN_BEGIN static const uint8_t s_fido_report_desc[HID_FIDO_REPORT_DESC_SIZ] __ALIGN_END = {
  0x06, 0xD0, 0xF1, /* Usage Page (FIDO Alliance: 0xF1D0) */
  0x09, 0x01,       /* Usage (U2F / CTAP Authenticator: 0x01) */
  0xA1, 0x01,       /* Collection (Application: 0x01) */
  0x09, 0x20,       /*   Usage (Input Report Data: 0x20) */
  0x15, 0x00,       /*   Logical Minimum (0) */
  0x26, 0xFF, 0x00, /*   Logical Maximum (255) */
  0x75, 0x08,       /*   Report Size (8 bits) */
  0x95, 0x40,       /*   Report Count (64 bytes) */
  0x81, 0x02,       /*   Input (Data, Variable, Absolute) */
  0x09, 0x21,       /*   Usage (Output Report Data: 0x21) */
  0x15, 0x00,       /*   Logical Minimum (0) */
  0x26, 0xFF, 0x00, /*   Logical Maximum (255) */
  0x75, 0x08,       /*   Report Size (8 bits) */
  0x95, 0x40,       /*   Report Count (64 bytes) */
  0x91, 0x02,       /*   Output (Data, Variable, Absolute) */
  0xC0              /* End Collection */
};

/* USB Composite Configuration Descriptor (125 bytes) */
__ALIGN_BEGIN static uint8_t s_composite_cfg_desc[USB_COMPOSITE_CONFIG_DESC_SIZ] __ALIGN_END = {
  /* Configuration Descriptor (9 bytes) */
  0x09,                                       /* bLength: Configuration Descriptor size */
  USB_DESC_TYPE_CONFIGURATION,                /* bDescriptorType: Configuration */
  LOBYTE(USB_COMPOSITE_CONFIG_DESC_SIZ),      /* wTotalLength: 125 bytes */
  HIBYTE(USB_COMPOSITE_CONFIG_DESC_SIZ),
  USBD_COMPOSITE_NUM_INTERFACES,              /* bNumInterfaces: 2 interfaces */
  0x01,                                       /* bConfigurationValue: 1 */
  0x00,                                       /* iConfiguration: 0 */
  0x80,                                       /* bmAttributes: Bus powered */
  0xFA,                                       /* MaxPower 500 mA */

  /* =========================================================================
   * INTERFACE 0: CCID Smart Card Reader (Class 0x0B)
   * ========================================================================= */
  0x09,                                       /* bLength: Interface Descriptor size */
  USB_DESC_TYPE_INTERFACE,                    /* bDescriptorType: Interface */
  USBD_CCID_INTERFACE_NUM,                    /* bInterfaceNumber: 0 */
  0x00,                                       /* bAlternateSetting: 0 */
  0x03,                                       /* bNumEndpoints: 3 */
  0x0B,                                       /* bInterfaceClass: Smart Card (0x0B) */
  0x00,                                       /* bInterfaceSubClass: None */
  0x00,                                       /* bInterfaceProtocol: None */
  0x00,                                       /* iInterface: 0 */

  /* Class-Specific CCID Functional Descriptor (54 bytes) */
  0x36,                                       /* bLength: 54 bytes */
  0x21,                                       /* bDescriptorType: Functional Descriptor */
  0x10, 0x01,                                 /* bcdCCID: Rev 1.10 */
  0x00,                                       /* bMaxSlotIndex: 0 */
  0x07,                                       /* bVoltageSupport: 5V, 3V, 1.8V */
  0x03, 0x00, 0x00, 0x00,                     /* dwProtocols: T=0 and T=1 */
  0xA0, 0x0F, 0x00, 0x00,                     /* dwDefaultClock: 4.0 MHz */
  0xA0, 0x0F, 0x00, 0x00,                     /* dwMaximumClock: 4.0 MHz */
  0x00,                                       /* bNumClockSupported: 0 */
  0x80, 0x25, 0x00, 0x00,                     /* dwDataRate: 9600 bps */
  0x00, 0xC2, 0x01, 0x00,                     /* dwMaxDataRate: 115200 bps */
  0x00,                                       /* bNumDataRatesSupported: 0 */
  0xFE, 0x00, 0x00, 0x00,                     /* dwMaxIFSD: 254 bytes */
  0x00, 0x00, 0x00, 0x00,                     /* dwSynchProtocols: None */
  0x00, 0x00, 0x00, 0x00,                     /* dwMechanical: None */
  0x40, 0x00, 0x02, 0x00,                     /* dwFeatures: 0x00020040 (Short APDU + Auto PPS) */
  0x0F, 0x01, 0x00, 0x00,                     /* dwMaxCCIDMessageLength: 271 bytes */
  0x00,                                       /* bClassGetResponse: Echo */
  0x00,                                       /* bClassEnvelope: Echo */
  0x00, 0x00,                                 /* wLcdLayout: None */
  0x00,                                       /* bPINSupport: None */
  0x01,                                       /* bMaxCCIDBusySlots: 1 */

  /* EP1 Bulk OUT (CCID) */
  0x07,                                       /* bLength */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType */
  CCID_BULK_OUT_EP,                           /* bEndpointAddress: EP1 OUT */
  USBD_EP_TYPE_BULK,                          /* bmAttributes: Bulk */
  LOBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),       /* wMaxPacketSize: 64 */
  HIBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),
  0x00,                                       /* bInterval: 0 */

  /* EP1 Bulk IN (CCID) */
  0x07,                                       /* bLength */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType */
  CCID_BULK_IN_EP,                            /* bEndpointAddress: EP1 IN */
  USBD_EP_TYPE_BULK,                          /* bmAttributes: Bulk */
  LOBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),       /* wMaxPacketSize: 64 */
  HIBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),
  0x00,                                       /* bInterval: 0 */

  /* EP2 Interrupt IN (CCID) */
  0x07,                                       /* bLength */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType */
  CCID_INTR_IN_EP,                            /* bEndpointAddress: EP2 IN */
  USBD_EP_TYPE_INTR,                          /* bmAttributes: Interrupt */
  LOBYTE(CCID_INTR_FS_MAX_PACKET_SIZE),       /* wMaxPacketSize: 8 */
  HIBYTE(CCID_INTR_FS_MAX_PACKET_SIZE),
  0x10,                                       /* bInterval: 16 ms */

  /* =========================================================================
   * INTERFACE 1: FIDO2 HID Authenticator (Class 0x03)
   * ========================================================================= */
  0x09,                                       /* bLength */
  USB_DESC_TYPE_INTERFACE,                    /* bDescriptorType: Interface */
  USBD_HID_INTERFACE_NUM,                     /* bInterfaceNumber: 1 */
  0x00,                                       /* bAlternateSetting: 0 */
  0x02,                                       /* bNumEndpoints: 2 */
  0x03,                                       /* bInterfaceClass: HID (0x03) */
  0x00,                                       /* bInterfaceSubClass: None */
  0x00,                                       /* bInterfaceProtocol: None */
  0x00,                                       /* iInterface: 0 */

  /* HID Class Descriptor (9 bytes) */
  0x09,                                       /* bLength: 9 bytes */
  0x21,                                       /* bDescriptorType: HID */
  0x11, 0x01,                                 /* bcdHID: 1.11 */
  0x00,                                       /* bCountryCode: 0 */
  0x01,                                       /* bNumDescriptors: 1 */
  0x22,                                       /* bDescriptorType: Report */
  LOBYTE(HID_FIDO_REPORT_DESC_SIZ),           /* wDescriptorLength: 34 */
  HIBYTE(HID_FIDO_REPORT_DESC_SIZ),

  /* EP3 Interrupt OUT (FIDO2 HID) */
  0x07,                                       /* bLength */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType */
  HID_FIDO_OUT_EP,                            /* bEndpointAddress: EP3 OUT */
  USBD_EP_TYPE_INTR,                          /* bmAttributes: Interrupt */
  LOBYTE(HID_FIDO_REPORT_SIZE),               /* wMaxPacketSize: 64 */
  HIBYTE(HID_FIDO_REPORT_SIZE),
  HID_FIDO_BINTERVAL,                         /* bInterval: 5 ms */

  /* EP3 Interrupt IN (FIDO2 HID) */
  0x07,                                       /* bLength */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType */
  HID_FIDO_IN_EP,                             /* bEndpointAddress: EP3 IN */
  USBD_EP_TYPE_INTR,                          /* bmAttributes: Interrupt */
  LOBYTE(HID_FIDO_REPORT_SIZE),               /* wMaxPacketSize: 64 */
  HIBYTE(HID_FIDO_REPORT_SIZE),
  HID_FIDO_BINTERVAL                          /* bInterval: 5 ms */
};

/* Static Class Handle */
static USBD_Composite_HandleTypeDef s_comp_handle;

/* Forward declarations */
static uint8_t USBD_COMPOSITE_Init(USBD_HandleTypeDef *pdev, uint8_t cfgidx);
static uint8_t USBD_COMPOSITE_DeInit(USBD_HandleTypeDef *pdev, uint8_t cfgidx);
static uint8_t USBD_COMPOSITE_Setup(USBD_HandleTypeDef *pdev, USBD_SetupReqTypedef *req);
static uint8_t USBD_COMPOSITE_DataIn(USBD_HandleTypeDef *pdev, uint8_t epnum);
static uint8_t USBD_COMPOSITE_DataOut(USBD_HandleTypeDef *pdev, uint8_t epnum);
static uint8_t *USBD_COMPOSITE_GetCfgDesc(uint16_t *length);

USBD_ClassTypeDef USBD_COMPOSITE = {
  USBD_COMPOSITE_Init,
  USBD_COMPOSITE_DeInit,
  USBD_COMPOSITE_Setup,
  NULL, /* EP0_TxSent */
  NULL, /* EP0_RxReady */
  USBD_COMPOSITE_DataIn,
  USBD_COMPOSITE_DataOut,
  NULL, /* SOF */
  NULL, /* IsoINIncomplete */
  NULL, /* IsoOUTIncomplete */
  USBD_COMPOSITE_GetCfgDesc,
  USBD_COMPOSITE_GetCfgDesc,
  USBD_COMPOSITE_GetCfgDesc,
  NULL, /* DeviceQualifier */
};

static uint8_t USBD_COMPOSITE_Init(USBD_HandleTypeDef *pdev, uint8_t cfgidx)
{
  (void)cfgidx;
  pdev->pClassData = &s_comp_handle;
  memset(&s_comp_handle, 0, sizeof(USBD_Composite_HandleTypeDef));

  /* 1. Open CCID Endpoints (EP1 OUT, EP1 IN, EP2 IN) */
  USBD_LL_OpenEP(pdev, CCID_BULK_OUT_EP, USBD_EP_TYPE_BULK, CCID_DATA_FS_MAX_PACKET_SIZE);
  pdev->ep_out[CCID_BULK_OUT_EP & 0x0FU].is_used = 1U;

  USBD_LL_OpenEP(pdev, CCID_BULK_IN_EP, USBD_EP_TYPE_BULK, CCID_DATA_FS_MAX_PACKET_SIZE);
  pdev->ep_in[CCID_BULK_IN_EP & 0x7FU].is_used = 1U;

  USBD_LL_OpenEP(pdev, CCID_INTR_IN_EP, USBD_EP_TYPE_INTR, CCID_INTR_FS_MAX_PACKET_SIZE);
  pdev->ep_in[CCID_INTR_IN_EP & 0x7FU].is_used = 1U;

  /* 2. Open FIDO2 HID Endpoints (EP3 OUT, EP3 IN) */
  USBD_LL_OpenEP(pdev, HID_FIDO_OUT_EP, USBD_EP_TYPE_INTR, HID_FIDO_REPORT_SIZE);
  pdev->ep_out[HID_FIDO_OUT_EP & 0x0FU].is_used = 1U;

  USBD_LL_OpenEP(pdev, HID_FIDO_IN_EP, USBD_EP_TYPE_INTR, HID_FIDO_REPORT_SIZE);
  pdev->ep_in[HID_FIDO_IN_EP & 0x7FU].is_used = 1U;

  /* 3. Prepare reception buffers */
  USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, s_comp_handle.ccid_rx, CCID_DATA_FS_MAX_PACKET_SIZE);
  USBD_LL_PrepareReceive(pdev, HID_FIDO_OUT_EP, s_comp_handle.hid_rx, HID_FIDO_REPORT_SIZE);

  /* 4. Initialize Protocol Subsystems */
  APDU_Init();
  CTAPHID_Init();

  printf("[USB] Composite Device Initialized (IF0: CCID Smart Card, IF1: FIDO2 HID)\r\n");
  return USBD_OK;
}

static uint8_t USBD_COMPOSITE_DeInit(USBD_HandleTypeDef *pdev, uint8_t cfgidx)
{
  (void)cfgidx;
  USBD_LL_CloseEP(pdev, CCID_BULK_OUT_EP);
  pdev->ep_out[CCID_BULK_OUT_EP & 0x0FU].is_used = 0U;

  USBD_LL_CloseEP(pdev, CCID_BULK_IN_EP);
  pdev->ep_in[CCID_BULK_IN_EP & 0x7FU].is_used = 0U;

  USBD_LL_CloseEP(pdev, CCID_INTR_IN_EP);
  pdev->ep_in[CCID_INTR_IN_EP & 0x7FU].is_used = 0U;

  USBD_LL_CloseEP(pdev, HID_FIDO_OUT_EP);
  pdev->ep_out[HID_FIDO_OUT_EP & 0x0FU].is_used = 0U;

  USBD_LL_CloseEP(pdev, HID_FIDO_IN_EP);
  pdev->ep_in[HID_FIDO_IN_EP & 0x7FU].is_used = 0U;

  pdev->pClassData = NULL;
  return USBD_OK;
}

static uint8_t USBD_COMPOSITE_Setup(USBD_HandleTypeDef *pdev, USBD_SetupReqTypedef *req)
{
  uint8_t iface = LOBYTE(req->wIndex);

  switch (req->bmRequest & USB_REQ_TYPE_MASK)
  {
    case USB_REQ_TYPE_STANDARD:
      switch (req->bRequest)
      {
        case USB_REQ_GET_DESCRIPTOR:
          if (iface == USBD_HID_INTERFACE_NUM && (req->wValue >> 8) == 0x22)
          {
            /* HID Report Descriptor request */
            uint16_t len = (req->wLength < HID_FIDO_REPORT_DESC_SIZ) ? req->wLength : HID_FIDO_REPORT_DESC_SIZ;
            USBD_CtlSendData(pdev, (uint8_t *)s_fido_report_desc, len);
            return USBD_OK;
          }
          else if (iface == USBD_HID_INTERFACE_NUM && (req->wValue >> 8) == 0x21)
          {
            /* HID Descriptor request */
            uint16_t len = (req->wLength < 9) ? req->wLength : 9;
            USBD_CtlSendData(pdev, (uint8_t *)&s_composite_cfg_desc[9 + 84 + 9], len);
            return USBD_OK;
          }
          break;

        default:
          break;
      }
      break;

    case USB_REQ_TYPE_CLASS:
      if (iface == USBD_HID_INTERFACE_NUM)
      {
        switch (req->bRequest)
        {
          case 0x0A: /* SET_IDLE */
            return USBD_OK;
          case 0x02: /* GET_IDLE */
          {
            uint8_t idle = 0;
            USBD_CtlSendData(pdev, &idle, 1);
            return USBD_OK;
          }
          case 0x01: /* GET_REPORT */
            USBD_CtlSendData(pdev, s_comp_handle.hid_tx, 64);
            return USBD_OK;
          default:
            break;
        }
      }
      else if (iface == USBD_CCID_INTERFACE_NUM)
      {
        /* CCID Class Requests */
        if (req->bRequest == 0x02) /* GET_CLOCK_FREQUENCIES */
        {
          static const uint32_t freqs[1] = {4000};
          USBD_CtlSendData(pdev, (uint8_t *)freqs, 4);
          return USBD_OK;
        }
        else if (req->bRequest == 0x03) /* GET_DATA_RATES */
        {
          static const uint32_t rates[1] = {9600};
          USBD_CtlSendData(pdev, (uint8_t *)rates, 4);
          return USBD_OK;
        }
      }
      break;

    default:
      break;
  }
  return USBD_OK;
}

/* Dispatch complete CCID frame */
static void CCID_ProcessMessage(USBD_HandleTypeDef *pdev, const uint8_t *rx)
{
  USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)pdev->pClassData;
  uint8_t msg_type = rx[0];
  uint8_t seq = rx[6];
  uint32_t data_len = rx[1] |
                      ((uint32_t)rx[2] << 8) |
                      ((uint32_t)rx[3] << 16) |
                      ((uint32_t)rx[4] << 24);

  uint32_t resp_len = 0;
  uint8_t *tx = h->ccid_tx;
  memset(tx, 0, CCID_HEADER_SIZE);

  switch (msg_type)
  {
    case PC_TO_RDR_ICC_POWER_ON:
      tx[0] = RDR_TO_PC_DATA_BLOCK;
      tx[1] = sizeof(s_piv_atr) & 0xFF;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00; /* Slot 0 */
      tx[6] = seq;
      tx[7] = 0x00; /* CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS */
      tx[8] = 0x00;
      tx[9] = 0x00;
      memcpy(&tx[10], s_piv_atr, sizeof(s_piv_atr));
      resp_len = 10 + sizeof(s_piv_atr);
      printf("[CCID] IccPowerOn -> Sending PIV ATR (%d bytes)\r\n", (int)sizeof(s_piv_atr));
      break;

    case PC_TO_RDR_GET_SLOT_STATUS:
      tx[0] = RDR_TO_PC_SLOT_STATUS;
      tx[1] = 0x00;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = 0x00;
      tx[8] = 0x00;
      tx[9] = 0x00;
      resp_len = 10;
      break;

    case PC_TO_RDR_ICC_POWER_OFF:
      tx[0] = RDR_TO_PC_SLOT_STATUS;
      tx[1] = 0x00;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = 0x01; /* Inactive */
      tx[8] = 0x00;
      tx[9] = 0x00;
      resp_len = 10;
      break;

    case PC_TO_RDR_XFR_BLOCK:
    {
      const uint8_t *apdu_bytes = &rx[10];
      uint16_t apdu_len = (uint16_t)data_len;
      uint16_t rapdu_len = APDU_ProcessFrame(apdu_bytes, apdu_len, &tx[10], CCID_MAX_MESSAGE_SIZE - 10);
      tx[0] = RDR_TO_PC_DATA_BLOCK;
      tx[1] = (uint8_t)(rapdu_len & 0xFF);
      tx[2] = (uint8_t)((rapdu_len >> 8) & 0xFF);
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = 0x00;
      tx[8] = 0x00;
      tx[9] = 0x00;
      resp_len = 10 + rapdu_len;
      break;
    }

    case PC_TO_RDR_GET_PARAMETERS:
    case PC_TO_RDR_RESET_PARAMETERS:
      tx[0] = RDR_TO_PC_PARAMETERS;
      tx[1] = 0x07;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = 0x00;
      tx[8] = 0x00;
      tx[9] = 0x01; /* Protocol T=1 */
      tx[10] = 0x13;
      tx[11] = 0x10;
      tx[12] = 0x00;
      tx[13] = 0x15;
      tx[14] = 0x00;
      tx[15] = 0xFE;
      tx[16] = 0x00;
      resp_len = 17;
      break;

    case PC_TO_RDR_SET_PARAMETERS:
    {
      uint8_t req_proto = rx[7];
      if (req_proto == 0x00)
      {
        tx[0] = RDR_TO_PC_PARAMETERS;
        tx[1] = 0x05;
        tx[2] = 0x00;
        tx[3] = 0x00;
        tx[4] = 0x00;
        tx[5] = 0x00;
        tx[6] = seq;
        tx[7] = 0x00;
        tx[8] = 0x00;
        tx[9] = 0x00; /* Protocol T=0 */
        tx[10] = 0x11;
        tx[11] = 0x00;
        tx[12] = 0x00;
        tx[13] = 0x0A;
        tx[14] = 0x00;
        resp_len = 15;
      }
      else
      {
        tx[0] = RDR_TO_PC_PARAMETERS;
        tx[1] = 0x07;
        tx[2] = 0x00;
        tx[3] = 0x00;
        tx[4] = 0x00;
        tx[5] = 0x00;
        tx[6] = seq;
        tx[7] = 0x00;
        tx[8] = 0x00;
        tx[9] = 0x01; /* Protocol T=1 */
        tx[10] = 0x13;
        tx[11] = 0x10;
        tx[12] = 0x00;
        tx[13] = 0x15;
        tx[14] = 0x00;
        tx[15] = 0xFE;
        tx[16] = 0x00;
        resp_len = 17;
      }
      break;
    }

    default:
      tx[0] = RDR_TO_PC_SLOT_STATUS;
      tx[1] = 0x00;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = 0x40; /* Failed */
      tx[8] = 0x01;
      tx[9] = 0x00;
      resp_len = 10;
      break;
  }

  pdev->ep_in[CCID_BULK_IN_EP & 0xFU].total_length = resp_len;
  USBD_LL_Transmit(pdev, CCID_BULK_IN_EP, tx, resp_len);
}

static uint8_t CCID_SendTimeExtension(USBD_HandleTypeDef *pdev, uint8_t seq)
{
  USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)pdev->pClassData;
  uint8_t *tx = h->ccid_time_ext_tx;

  memset(tx, 0, CCID_HEADER_SIZE);
  tx[0] = RDR_TO_PC_DATA_BLOCK;
  tx[5] = 0x00;
  tx[6] = seq;
  tx[7] = CCID_CMD_STATUS_TIME_EXTENSION;
  tx[8] = 0xFF;

  h->ccid_time_ext_in_flight = 1;
  h->ccid_time_ext_complete = 0;
  if (USBD_LL_Transmit(pdev, CCID_BULK_IN_EP, tx, CCID_HEADER_SIZE) != USBD_OK)
  {
    h->ccid_time_ext_in_flight = 0;
    return USBD_FAIL;
  }
  return USBD_OK;
}

void USBD_COMPOSITE_Task(USBD_HandleTypeDef *pdev)
{
  USBD_Composite_HandleTypeDef *h;

  if (pdev == NULL || pdev->pClassData == NULL) return;
  h = (USBD_Composite_HandleTypeDef *)pdev->pClassData;
  if (!h->ccid_apdu_pending || !h->ccid_time_ext_complete) return;

  CCID_ProcessMessage(pdev, h->ccid_pending_rx);
  h->ccid_apdu_pending = 0;
  h->ccid_time_ext_complete = 0;
}

static uint8_t USBD_COMPOSITE_DataOut(USBD_HandleTypeDef *pdev, uint8_t epnum)
{
  USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)pdev->pClassData;
  if (!h) return USBD_FAIL;

  if (epnum == (CCID_BULK_OUT_EP & 0x7FU))
  {
    uint32_t rx_len = USBD_LL_GetRxDataSize(pdev, epnum);
    h->ccid_rx_len += rx_len;

    if (h->ccid_rx_len < CCID_HEADER_SIZE)
    {
      USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, &h->ccid_rx[h->ccid_rx_len], CCID_DATA_FS_MAX_PACKET_SIZE);
      return USBD_OK;
    }

    uint32_t data_len = h->ccid_rx[1] |
                        ((uint32_t)h->ccid_rx[2] << 8) |
                        ((uint32_t)h->ccid_rx[3] << 16) |
                        ((uint32_t)h->ccid_rx[4] << 24);
    uint32_t total_expected = CCID_HEADER_SIZE + data_len;

    if (total_expected > CCID_MAX_MESSAGE_SIZE)
    {
      h->ccid_rx_len = 0;
      USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, h->ccid_rx, CCID_DATA_FS_MAX_PACKET_SIZE);
      return USBD_FAIL;
    }

    if (h->ccid_rx_len < total_expected)
    {
      uint32_t remaining = total_expected - h->ccid_rx_len;
      uint32_t next_read = (remaining > CCID_DATA_FS_MAX_PACKET_SIZE) ? CCID_DATA_FS_MAX_PACKET_SIZE : remaining;
      USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, &h->ccid_rx[h->ccid_rx_len], (uint16_t)next_read);
      return USBD_OK;
    }

    /* Complete message received */
    h->ccid_rx_len = 0;
    if (h->ccid_rx[CCID_OFFSET_MSG_TYPE] == PC_TO_RDR_XFR_BLOCK)
    {
      if (!h->ccid_apdu_pending)
      {
        memcpy(h->ccid_pending_rx, h->ccid_rx, total_expected);
        h->ccid_apdu_pending = 1;

        if (CCID_SendTimeExtension(pdev, h->ccid_pending_rx[CCID_OFFSET_SEQ]) != USBD_OK)
        {
          h->ccid_apdu_pending = 0;
          h->ccid_time_ext_complete = 0;
          CCID_ProcessMessage(pdev, h->ccid_rx);
        }
      }
    }
    else
    {
      CCID_ProcessMessage(pdev, h->ccid_rx);
    }
    USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, h->ccid_rx, CCID_DATA_FS_MAX_PACKET_SIZE);
  }
  else if (epnum == (HID_FIDO_OUT_EP & 0x7FU))
  {
    uint16_t out_len = 0;
    CTAPHID_ProcessPacket(h->hid_rx, h->hid_tx, &out_len);

    if (out_len > 0)
    {
      h->hid_tx_busy = 1;
      USBD_LL_Transmit(pdev, HID_FIDO_IN_EP, h->hid_tx, HID_FIDO_REPORT_SIZE);
    }

    USBD_LL_PrepareReceive(pdev, HID_FIDO_OUT_EP, h->hid_rx, HID_FIDO_REPORT_SIZE);
  }

  return USBD_OK;
}

static uint8_t USBD_COMPOSITE_DataIn(USBD_HandleTypeDef *pdev, uint8_t epnum)
{
  USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)pdev->pClassData;
  if (!h) return USBD_FAIL;

  if (epnum == (CCID_BULK_IN_EP & 0x7FU))
  {
    if (h->ccid_time_ext_in_flight)
    {
      h->ccid_time_ext_in_flight = 0;
      h->ccid_time_ext_complete = 1;
      return USBD_OK;
    }

    if ((pdev->ep_in[epnum & 0xFU].total_length > 0U) &&
        ((pdev->ep_in[epnum & 0xFU].total_length % CCID_DATA_FS_MAX_PACKET_SIZE) == 0U))
    {
      pdev->ep_in[epnum & 0xFU].total_length = 0U;
      USBD_LL_Transmit(pdev, epnum, NULL, 0U);
    }
  }
  else if (epnum == (HID_FIDO_IN_EP & 0x7FU))
  {
    if (CTAPHID_HasPendingResponse())
    {
      CTAPHID_GetNextResponsePacket(h->hid_tx);
      USBD_LL_Transmit(pdev, HID_FIDO_IN_EP, h->hid_tx, HID_FIDO_REPORT_SIZE);
    }
    else
    {
      h->hid_tx_busy = 0;
    }
  }

  return USBD_OK;
}

static uint8_t *USBD_COMPOSITE_GetCfgDesc(uint16_t *length)
{
  *length = sizeof(s_composite_cfg_desc);
  return (uint8_t *)s_composite_cfg_desc;
}
