/**
  ******************************************************************************
  * @file    usbd_ccid.c
  * @brief   USB CCID Smart Card Device Class implementation.
  *          Complies with USB CCID Specification Rev 1.1 and NIST SP 800-73 PIV.
  ******************************************************************************
  */

/* Includes ------------------------------------------------------------------*/
#include "usbd_ccid.h"
#include "usbd_desc.h"
#include "usbd_ctlreq.h"
#include "apdu_protocol.h"
#include <string.h>
#include <stdio.h>

/* Private Function Prototypes -----------------------------------------------*/
static uint8_t *USBD_CCID_GetFSCfgDesc(uint16_t *length);
static uint8_t *USBD_CCID_GetDeviceQualifierDescriptor(uint16_t *length);

/* Standard PIV Card ATR (Answer To Reset) compliant with ISO 7816-3 & NIST SP 800-73 (T=1) */
static const uint8_t s_piv_atr[] = {
  0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15,
  0x80, 0x31, 0x80, 0x65, 0xB0, 0x83, 0x11, 0x00, 0xC8, 0x83, 0x00, 0x90, 0x00,
  0x18
};

/* CCID Full-Speed Configuration Descriptor ----------------------------------*/
__ALIGN_BEGIN static uint8_t USBD_CCID_CfgFSDesc[USB_CCID_CONFIG_DESC_SIZ] __ALIGN_END =
{
  /* Configuration Descriptor */
  0x09,                                       /* bLength: Configuration Descriptor size */
  USB_DESC_TYPE_CONFIGURATION,                /* bDescriptorType: Configuration */
  LOBYTE(USB_CCID_CONFIG_DESC_SIZ),           /* wTotalLength: 93 bytes */
  HIBYTE(USB_CCID_CONFIG_DESC_SIZ),
  0x01,                                       /* bNumInterfaces: 1 interface */
  0x01,                                       /* bConfigurationValue: Configuration value */
  0x00,                                       /* iConfiguration: Index of string descriptor */
  0x80,                                       /* bmAttributes: Bus powered */
  0xFA,                                       /* MaxPower 500 mA */

  /* Interface Descriptor */
  0x09,                                       /* bLength: Interface Descriptor size */
  USB_DESC_TYPE_INTERFACE,                    /* bDescriptorType: Interface */
  0x00,                                       /* bInterfaceNumber: Number of Interface */
  0x00,                                       /* bAlternateSetting: Alternate setting */
  0x03,                                       /* bNumEndpoints: 3 endpoints */
  0x0B,                                       /* bInterfaceClass: Smart Card (0x0B) */
  0x00,                                       /* bInterfaceSubClass: None */
  0x00,                                       /* bInterfaceProtocol: None */
  0x00,                                       /* iInterface: Index of string descriptor */

  /* Class-Specific CCID Functional Descriptor (54 bytes) */
  0x36,                                       /* bLength: 54 bytes */
  0x21,                                       /* bDescriptorType: Functional Descriptor */
  0x10, 0x01,                                 /* bcdCCID: Rev 1.10 */
  0x00,                                       /* bMaxSlotIndex: 0 (1 slot) */
  0x07,                                       /* bVoltageSupport: 5.0V, 3.0V, 1.8V */
  0x03, 0x00, 0x00, 0x00,                     /* dwProtocols: T=0 and T=1 */
  0xA0, 0x0F, 0x00, 0x00,                     /* dwDefaultClock: 4.0 MHz (4000 kHz) */
  0xA0, 0x0F, 0x00, 0x00,                     /* dwMaximumClock: 4.0 MHz */
  0x00,                                       /* bNumClockSupported: 0 */
  0x80, 0x25, 0x00, 0x00,                     /* dwDataRate: 9600 bps */
  0x00, 0xC2, 0x01, 0x00,                     /* dwMaxDataRate: 115200 bps */
  0x00,                                       /* bNumDataRatesSupported: 0 */
  0xFE, 0x00, 0x00, 0x00,                     /* dwMaxIFSD: 254 bytes */
  0x00, 0x00, 0x00, 0x00,                     /* dwSynchProtocols: None */
  0x00, 0x00, 0x00, 0x00,                     /* dwMechanical: None */
  0x40, 0x00, 0x02, 0x00,                     /* dwFeatures: 0x00020040 (Short APDU level exchange + Auto PPS) */
  0x0F, 0x01, 0x00, 0x00,                     /* dwMaxCCIDMessageLength: 271 bytes */
  0x00,                                       /* bClassGetResponse: Echo */
  0x00,                                       /* bClassEnvelope: Echo */
  0x00, 0x00,                                 /* wLcdLayout: None */
  0x00,                                       /* bPINSupport: None */
  0x01,                                       /* bMaxCCIDBusySlots: 1 */

  /* Bulk OUT Endpoint Descriptor */
  0x07,                                       /* bLength: Endpoint Descriptor size */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType: Endpoint */
  CCID_BULK_OUT_EP,                           /* bEndpointAddress: EP1 OUT */
  USBD_EP_TYPE_BULK,                          /* bmAttributes: Bulk */
  LOBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),       /* wMaxPacketSize: 64 */
  HIBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),
  0x00,                                       /* bInterval: Ignore for bulk */

  /* Bulk IN Endpoint Descriptor */
  0x07,                                       /* bLength: Endpoint Descriptor size */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType: Endpoint */
  CCID_BULK_IN_EP,                            /* bEndpointAddress: EP1 IN */
  USBD_EP_TYPE_BULK,                          /* bmAttributes: Bulk */
  LOBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),       /* wMaxPacketSize: 64 */
  HIBYTE(CCID_DATA_FS_MAX_PACKET_SIZE),
  0x00,                                       /* bInterval: Ignore for bulk */

  /* Interrupt IN Endpoint Descriptor */
  0x07,                                       /* bLength: Endpoint Descriptor size */
  USB_DESC_TYPE_ENDPOINT,                     /* bDescriptorType: Endpoint */
  CCID_INTR_IN_EP,                            /* bEndpointAddress: EP2 IN */
  USBD_EP_TYPE_INTR,                          /* bmAttributes: Interrupt */
  LOBYTE(CCID_INTR_FS_MAX_PACKET_SIZE),       /* wMaxPacketSize: 8 */
  HIBYTE(CCID_INTR_FS_MAX_PACKET_SIZE),
  0x10                                        /* bInterval: 16 ms polling */
};

/* Device Qualifier Descriptor */
__ALIGN_BEGIN static uint8_t USBD_CCID_DeviceQualifierDesc[USB_LEN_DEV_QUALIFIER_DESC] __ALIGN_END =
{
  USB_LEN_DEV_QUALIFIER_DESC,
  USB_DESC_TYPE_DEVICE_QUALIFIER,
  0x00,
  0x02,
  0x0B,                                       /* bDeviceClass: Smart Card */
  0x00,
  0x00,
  0x40,
  0x01,
  0x00,
};

/* CCID Class Interface Callbacks */
USBD_ClassTypeDef USBD_CCID =
{
  USBD_CCID_Init,
  USBD_CCID_DeInit,
  USBD_CCID_Setup,
  NULL,                 /* EP0_TxSent */
  USBD_CCID_EP0_RxReady,
  USBD_CCID_DataIn,
  USBD_CCID_DataOut,
  NULL,                 /* SOF */
  NULL,                 /* IsoINIncomplete */
  NULL,                 /* IsoOUTIncomplete */
  USBD_CCID_GetFSCfgDesc,
  USBD_CCID_GetFSCfgDesc,
  USBD_CCID_GetFSCfgDesc,
  USBD_CCID_GetDeviceQualifierDescriptor,
};

/* Exported Class Functions --------------------------------------------------*/

uint8_t USBD_CCID_Init(USBD_HandleTypeDef *pdev, uint8_t cfgidx)
{
  (void)cfgidx;
  USBD_CCID_HandleTypeDef *hccid;

  /* Open Endpoints */
  USBD_LL_OpenEP(pdev, CCID_BULK_IN_EP, USBD_EP_TYPE_BULK, CCID_DATA_FS_MAX_PACKET_SIZE);
  USBD_LL_OpenEP(pdev, CCID_BULK_OUT_EP, USBD_EP_TYPE_BULK, CCID_DATA_FS_MAX_PACKET_SIZE);
  USBD_LL_OpenEP(pdev, CCID_INTR_IN_EP, USBD_EP_TYPE_INTR, CCID_INTR_FS_MAX_PACKET_SIZE);

  pdev->ep_in[CCID_BULK_IN_EP & 0x7FU].is_used = 1U;
  pdev->ep_out[CCID_BULK_OUT_EP & 0x7FU].is_used = 1U;
  pdev->ep_in[CCID_INTR_IN_EP & 0x7FU].is_used = 1U;

  /* Allocate memory for CCID handle */
  static USBD_CCID_HandleTypeDef s_hccid_instance;
  hccid = &s_hccid_instance;
  pdev->pClassData = (void *)hccid;

  if (pdev->pClassData == NULL)
  {
    return USBD_FAIL;
  }

  memset(hccid, 0, sizeof(USBD_CCID_HandleTypeDef));
  hccid->SlotStatus = CCID_ICC_STATUS_ACTIVE;
  hccid->TxState = 0;
  hccid->RxState = 0;

  /* Prepare Out endpoint to receive next packet */
  USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, hccid->RxBuffer, CCID_DATA_FS_MAX_PACKET_SIZE);

  printf("[USBD CCID] Smart Card CCID Interface Initialized.\r\n");
  return USBD_OK;
}

uint8_t USBD_CCID_DeInit(USBD_HandleTypeDef *pdev, uint8_t cfgidx)
{
  (void)cfgidx;
  USBD_LL_CloseEP(pdev, CCID_BULK_IN_EP);
  USBD_LL_CloseEP(pdev, CCID_BULK_OUT_EP);
  USBD_LL_CloseEP(pdev, CCID_INTR_IN_EP);

  pdev->ep_in[CCID_BULK_IN_EP & 0x7FU].is_used = 0U;
  pdev->ep_out[CCID_BULK_OUT_EP & 0x7FU].is_used = 0U;
  pdev->ep_in[CCID_INTR_IN_EP & 0x7FU].is_used = 0U;

  pdev->pClassData = NULL;
  return USBD_OK;
}

uint8_t USBD_CCID_Setup(USBD_HandleTypeDef *pdev, USBD_SetupReqTypedef *req)
{
  USBD_CCID_HandleTypeDef *hccid = (USBD_CCID_HandleTypeDef *)pdev->pClassData;
  if (hccid == NULL) return USBD_FAIL;

  switch (req->bmRequest & USB_REQ_TYPE_MASK)
  {
    case USB_REQ_TYPE_CLASS:
      if (req->wLength)
      {
        if (req->bmRequest & 0x80U)
        {
          /* Class GET request */
          static uint8_t resp_buf[8] = {0};
          USBD_CtlSendData(pdev, resp_buf, (uint16_t)req->wLength);
        }
        else
        {
          /* Class SET request */
          USBD_CtlPrepareRx(pdev, hccid->RxBuffer, req->wLength);
        }
      }
      return USBD_OK;

    default:
      return USBD_OK;
  }
}

uint8_t USBD_CCID_EP0_RxReady(USBD_HandleTypeDef *pdev)
{
  (void)pdev;
  return USBD_OK;
}

uint8_t USBD_CCID_DataIn(USBD_HandleTypeDef *pdev, uint8_t epnum)
{
  USBD_CCID_HandleTypeDef *hccid = (USBD_CCID_HandleTypeDef *)pdev->pClassData;
  if (pdev->pClassData == NULL) return USBD_FAIL;

  if (epnum == (CCID_BULK_IN_EP & 0x7FU))
  {
    if ((pdev->ep_in[epnum & 0xFU].total_length > 0U) &&
        ((pdev->ep_in[epnum & 0xFU].total_length % CCID_DATA_FS_MAX_PACKET_SIZE) == 0U))
    {
      /* Update the packet total length */
      pdev->ep_in[epnum & 0xFU].total_length = 0U;

      /* Send Zero-Length Packet (ZLP) to terminate USB bulk transfer */
      (void)USBD_LL_Transmit(pdev, epnum, NULL, 0U);
    }
    else
    {
      hccid->TxState = 0;
    }
  }

  return USBD_OK;
}

/**
  * @brief Handles incoming CCID command packets over Bulk OUT endpoint.
  */
uint8_t USBD_CCID_DataOut(USBD_HandleTypeDef *pdev, uint8_t epnum)
{
  USBD_CCID_HandleTypeDef *hccid = (USBD_CCID_HandleTypeDef *)pdev->pClassData;
  if (pdev->pClassData == NULL) return USBD_FAIL;

  if (epnum != (CCID_BULK_OUT_EP & 0x7FU)) return USBD_FAIL;

  uint32_t rx_len = USBD_LL_GetRxDataSize(pdev, epnum);
  hccid->RxLength += rx_len;

  if (hccid->RxLength < CCID_HEADER_SIZE)
  {
    /* Incomplete header, receive into remaining buffer */
    USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, &hccid->RxBuffer[hccid->RxLength], CCID_DATA_FS_MAX_PACKET_SIZE);
    return USBD_OK;
  }

  uint8_t msg_type = hccid->RxBuffer[0];
  uint32_t data_len = hccid->RxBuffer[1] |
                      ((uint32_t)hccid->RxBuffer[2] << 8) |
                      ((uint32_t)hccid->RxBuffer[3] << 16) |
                      ((uint32_t)hccid->RxBuffer[4] << 24);
  uint32_t total_expected = CCID_HEADER_SIZE + data_len;

  if (total_expected > CCID_MAX_MESSAGE_SIZE)
  {
    /* Overflow protection */
    hccid->RxLength = 0;
    USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, hccid->RxBuffer, CCID_DATA_FS_MAX_PACKET_SIZE);
    return USBD_FAIL;
  }

  if (hccid->RxLength < total_expected)
  {
    /* More packets to follow for this CCID message */
    uint32_t remaining = total_expected - hccid->RxLength;
    uint32_t next_read = (remaining > CCID_DATA_FS_MAX_PACKET_SIZE) ? CCID_DATA_FS_MAX_PACKET_SIZE : remaining;
    USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, &hccid->RxBuffer[hccid->RxLength], (uint16_t)next_read);
    return USBD_OK;
  }

  /* Full CCID message received! Reset RxLength for next transaction */
  hccid->RxLength = 0;

  uint8_t slot = hccid->RxBuffer[5];
  uint8_t seq  = hccid->RxBuffer[6];

  (void)slot;
  hccid->CurrentSeq = seq;

  uint32_t resp_len = 0;
  uint8_t *tx = hccid->TxBuffer;

  switch (msg_type)
  {
    case PC_TO_RDR_ICC_POWER_ON:
      /* Answer with RDR_to_PC_DataBlock containing PIV ATR */
      tx[0] = RDR_TO_PC_DATA_BLOCK;
      tx[1] = sizeof(s_piv_atr) & 0xFF;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00; /* Slot 0 */
      tx[6] = seq;
      tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS;
      tx[8] = 0x00; /* Error code */
      tx[9] = 0x00; /* Specific */
      memcpy(&tx[10], s_piv_atr, sizeof(s_piv_atr));
      resp_len = 10 + sizeof(s_piv_atr);
      printf("[CCID] IccPowerOn -> Sending PIV ATR (%d bytes)\r\n", (int)sizeof(s_piv_atr));
      break;

    case PC_TO_RDR_GET_SLOT_STATUS:
      /* Answer with RDR_to_PC_SlotStatus */
      tx[0] = RDR_TO_PC_SLOT_STATUS;
      tx[1] = 0x00;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS;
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
      tx[7] = CCID_ICC_STATUS_INACTIVE | CCID_CMD_STATUS_SUCCESS;
      tx[8] = 0x00;
      tx[9] = 0x00;
      resp_len = 10;
      break;

    case PC_TO_RDR_XFR_BLOCK:
    {
      const uint8_t *apdu_bytes = &hccid->RxBuffer[10];
      uint16_t apdu_len = (uint16_t)data_len;

      /* Process APDU through central protocol engine */
      uint16_t rapdu_len = APDU_ProcessFrame(apdu_bytes, apdu_len, &tx[10], CCID_MAX_MESSAGE_SIZE - 10);

      tx[0] = RDR_TO_PC_DATA_BLOCK;
      tx[1] = (uint8_t)(rapdu_len & 0xFF);
      tx[2] = (uint8_t)((rapdu_len >> 8) & 0xFF);
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS;
      tx[8] = 0x00;
      tx[9] = 0x00;
      resp_len = 10 + rapdu_len;
      break;
    }

    case PC_TO_RDR_GET_PARAMETERS:
    case PC_TO_RDR_RESET_PARAMETERS:
      /* Return Protocol T=1 parameters (7 bytes) matching ATR */
      tx[0] = RDR_TO_PC_PARAMETERS;
      tx[1] = 0x07;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS;
      tx[8] = 0x00;
      tx[9] = 0x01; /* Protocol T=1 */
      /* T=1 parameters matching ATR */
      tx[10] = 0x13; /* bmFindexDindex (matches TA1: 372/4) */
      tx[11] = 0x10; /* bmTCCKST1 (CRC/LRC checksum) */
      tx[12] = 0x00; /* bGuardTimeT1 */
      tx[13] = 0x15; /* bWaitingIntegerT1 (matches TB3: BWI=1, CWI=5) */
      tx[14] = 0x00; /* bClockStop */
      tx[15] = 0xFE; /* bIFSC: 254 bytes (matches TA3 0xFE) */
      tx[16] = 0x00; /* bNadValue */
      resp_len = 17;
      break;

    case PC_TO_RDR_SET_PARAMETERS:
    {
      uint8_t req_proto = hccid->RxBuffer[7];
      if (req_proto == 0x00)
      {
        /* Protocol T=0 */
        tx[0] = RDR_TO_PC_PARAMETERS;
        tx[1] = 0x05;
        tx[2] = 0x00;
        tx[3] = 0x00;
        tx[4] = 0x00;
        tx[5] = 0x00;
        tx[6] = seq;
        tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS;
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
        /* Protocol T=1 */
        tx[0] = RDR_TO_PC_PARAMETERS;
        tx[1] = 0x07;
        tx[2] = 0x00;
        tx[3] = 0x00;
        tx[4] = 0x00;
        tx[5] = 0x00;
        tx[6] = seq;
        tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_SUCCESS;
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
      /* Command not supported */
      tx[0] = RDR_TO_PC_SLOT_STATUS;
      tx[1] = 0x00;
      tx[2] = 0x00;
      tx[3] = 0x00;
      tx[4] = 0x00;
      tx[5] = 0x00;
      tx[6] = seq;
      tx[7] = CCID_ICC_STATUS_ACTIVE | CCID_CMD_STATUS_FAILED;
      tx[8] = 0x01; /* Slot error */
      tx[9] = 0x00;
      resp_len = 10;
      break;
  }

  /* Transmit Response */
  if (resp_len > 0)
  {
    hccid->TxLength = resp_len;
    hccid->TxState = 1;
    pdev->ep_in[CCID_BULK_IN_EP & 0xFU].total_length = resp_len;
    USBD_LL_Transmit(pdev, CCID_BULK_IN_EP, tx, (uint16_t)resp_len);
  }

  /* Prepare next receive */
  USBD_LL_PrepareReceive(pdev, CCID_BULK_OUT_EP, hccid->RxBuffer, CCID_DATA_FS_MAX_PACKET_SIZE);
  return USBD_OK;
}

static uint8_t *USBD_CCID_GetFSCfgDesc(uint16_t *length)
{
  *length = (uint16_t)sizeof(USBD_CCID_CfgFSDesc);
  return USBD_CCID_CfgFSDesc;
}

static uint8_t *USBD_CCID_GetDeviceQualifierDescriptor(uint16_t *length)
{
  *length = (uint16_t)sizeof(USBD_CCID_DeviceQualifierDesc);
  return USBD_CCID_DeviceQualifierDesc;
}
