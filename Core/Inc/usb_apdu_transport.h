/**
  ******************************************************************************
  * @file           : usb_apdu_transport.h
  * @brief          : Header for USB CDC APDU transport layer.
  ******************************************************************************
  */

#ifndef __USB_APDU_TRANSPORT_H__
#define __USB_APDU_TRANSPORT_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Includes ------------------------------------------------------------------*/
#include "main.h"
#include "usbd_cdc_if.h"

/* Defines -------------------------------------------------------------------*/
#define USB_APDU_RX_BUF_SIZE       2048
#define USB_APDU_TX_BUF_SIZE       2048

/* Exported Functions --------------------------------------------------------*/
void USB_APDU_Init(void);
void USB_APDU_RxCallback(const uint8_t *Buf, uint32_t Len);
void USB_APDU_Task(void);
uint8_t USB_APDU_SendResponse(const uint8_t *Buf, uint16_t Len);

#ifdef __cplusplus
}
#endif

#endif /* __USB_APDU_TRANSPORT_H__ */
