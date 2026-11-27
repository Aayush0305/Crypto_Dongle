/**
  ******************************************************************************
  * @file    usbd_composite.h
  * @brief   Header for usbd_composite.c (USB Composite Class: CCID + FIDO2 HID).
  ******************************************************************************
  */

#ifndef __USBD_COMPOSITE_H
#define __USBD_COMPOSITE_H

#ifdef __cplusplus
extern "C" {
#endif

#include "usbd_ioreq.h"

/* Interface Numbers */
#define USBD_CCID_INTERFACE_NUM                    0x00U
#define USBD_HID_INTERFACE_NUM                     0x01U
#define USBD_COMPOSITE_NUM_INTERFACES              0x02U

/* Interface 0: CCID Endpoints */
#define CCID_BULK_OUT_EP                           0x01U  /* EP1 OUT */
#define CCID_BULK_IN_EP                            0x81U  /* EP1 IN */
#define CCID_INTR_IN_EP                            0x82U  /* EP2 IN */

#define CCID_DATA_FS_MAX_PACKET_SIZE               64U
#define CCID_INTR_FS_MAX_PACKET_SIZE               8U
#define CCID_MAX_MESSAGE_SIZE                      1024U

/* Interface 1: FIDO2 HID Endpoints */
#define HID_FIDO_OUT_EP                            0x03U  /* EP3 OUT */
#define HID_FIDO_IN_EP                             0x83U  /* EP3 IN */

#define HID_FIDO_REPORT_SIZE                       64U
#define HID_FIDO_BINTERVAL                         0x05U  /* 5 ms */

/* Descriptor Sizes */
#define USB_COMPOSITE_CONFIG_DESC_SIZ              125U
#define CCID_CLASS_DESC_SIZ                        54U
#define HID_FIDO_REPORT_DESC_SIZ                   34U

/* Composite Class Structure */
typedef struct
{
  /* CCID Buffers */
  uint8_t  ccid_rx[CCID_MAX_MESSAGE_SIZE];
  uint8_t  ccid_tx[CCID_MAX_MESSAGE_SIZE];
  uint32_t ccid_rx_len;
  uint32_t ccid_tx_len;
  uint32_t ccid_tx_sent;
  uint8_t  ccid_seq;
  uint8_t  ccid_pending_rx[CCID_MAX_MESSAGE_SIZE];
  uint8_t  ccid_time_ext_tx[10];
  volatile uint8_t ccid_apdu_pending;
  volatile uint8_t ccid_time_ext_in_flight;
  volatile uint8_t ccid_time_ext_complete;

  /* HID FIDO Buffers */
  uint8_t  hid_rx[HID_FIDO_REPORT_SIZE];
  uint8_t  hid_tx[HID_FIDO_REPORT_SIZE];
  __IO uint8_t hid_tx_busy;
} USBD_Composite_HandleTypeDef;

extern USBD_ClassTypeDef USBD_COMPOSITE;
#define USBD_COMPOSITE_CLASS &USBD_COMPOSITE
void USBD_COMPOSITE_Task(USBD_HandleTypeDef *pdev);

#ifdef __cplusplus
}
#endif

#endif /* __USBD_COMPOSITE_H */
