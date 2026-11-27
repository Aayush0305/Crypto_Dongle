/**
  ******************************************************************************
  * @file    usbd_ccid.h
  * @brief   Header file for usbd_ccid.c (USB CCID Smart Card Device Class).
  *          Compliant with USB CCID Specification Rev 1.1.
  ******************************************************************************
  */

#ifndef __USBD_CCID_H
#define __USBD_CCID_H

#ifdef __cplusplus
extern "C" {
#endif

/* Includes ------------------------------------------------------------------*/
#include "usbd_ioreq.h"

/* CCID Endpoint Definitions -------------------------------------------------*/
#define CCID_BULK_IN_EP                            0x81U  /* Bulk IN */
#define CCID_BULK_OUT_EP                           0x01U  /* Bulk OUT */
#define CCID_INTR_IN_EP                            0x82U  /* Interrupt IN */

#define CCID_DATA_FS_MAX_PACKET_SIZE               64U
#define CCID_INTR_FS_MAX_PACKET_SIZE               8U

#define CCID_MAX_MESSAGE_SIZE                      1024U
#define CCID_HEADER_SIZE                           10U

/* CCID Command Messages (PC_to_RDR) -----------------------------------------*/
#define PC_TO_RDR_ICC_POWER_ON                     0x62U
#define PC_TO_RDR_ICC_POWER_OFF                    0x63U
#define PC_TO_RDR_GET_SLOT_STATUS                  0x65U
#define PC_TO_RDR_XFR_BLOCK                        0x6FU
#define PC_TO_RDR_GET_PARAMETERS                   0x6CU
#define PC_TO_RDR_RESET_PARAMETERS                 0x6DU
#define PC_TO_RDR_SET_PARAMETERS                   0x61U
#define PC_TO_RDR_ESCAPE                           0x6BU
#define PC_TO_RDR_ICC_CLOCK                        0x6EU
#define PC_TO_RDR_T0_APDU                          0x6AU
#define PC_TO_RDR_MECHANICAL                       0x71U
#define PC_TO_RDR_ABORT                            0x72U
#define PC_TO_RDR_SET_DATA_RATE_AND_CLOCK_FREQ     0x73U

/* CCID Response Messages (RDR_to_PC) ----------------------------------------*/
#define RDR_TO_PC_DATA_BLOCK                       0x80U
#define RDR_TO_PC_SLOT_STATUS                      0x81U
#define RDR_TO_PC_PARAMETERS                       0x82U
#define RDR_TO_PC_ESCAPE                           0x83U
#define RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQ         0x84U
#define RDR_TO_PC_NOTIFY_SLOT_CHANGE               0x50U

/* CCID Status Byte Values ---------------------------------------------------*/
#define CCID_ICC_STATUS_ACTIVE                     0x00U  /* Card present and active */
#define CCID_ICC_STATUS_INACTIVE                   0x01U  /* Card present and inactive */
#define CCID_ICC_STATUS_NO_CARD                    0x02U  /* No card present */

#define CCID_CMD_STATUS_SUCCESS                    0x00U  /* Command processed without error */
#define CCID_CMD_STATUS_FAILED                     0x40U  /* Command failed */
#define CCID_CMD_STATUS_TIME_EXTENSION             0x80U  /* Time extension requested */

/* CCID Descriptor Sizes -----------------------------------------------------*/
#define USB_CCID_CONFIG_DESC_SIZ                   93U
#define CCID_CLASS_DESC_SIZ                        54U

/* CCID Class Structure ------------------------------------------------------*/
typedef struct
{
  uint8_t  RxBuffer[CCID_MAX_MESSAGE_SIZE];
  uint8_t  TxBuffer[CCID_MAX_MESSAGE_SIZE];
  uint32_t RxLength;
  uint32_t TxLength;
  __IO uint32_t TxState;
  __IO uint32_t RxState;
  uint8_t  SlotStatus;
  uint8_t  CurrentSeq;
} USBD_CCID_HandleTypeDef;

extern USBD_ClassTypeDef USBD_CCID;
#define USBD_CCID_CLASS &USBD_CCID

/* Exported Functions --------------------------------------------------------*/
uint8_t USBD_CCID_Init(USBD_HandleTypeDef *pdev, uint8_t cfgidx);
uint8_t USBD_CCID_DeInit(USBD_HandleTypeDef *pdev, uint8_t cfgidx);
uint8_t USBD_CCID_Setup(USBD_HandleTypeDef *pdev, USBD_SetupReqTypedef *req);
uint8_t USBD_CCID_DataIn(USBD_HandleTypeDef *pdev, uint8_t epnum);
uint8_t USBD_CCID_DataOut(USBD_HandleTypeDef *pdev, uint8_t epnum);
uint8_t USBD_CCID_EP0_RxReady(USBD_HandleTypeDef *pdev);

uint8_t USBD_CCID_ReceivePacket(USBD_HandleTypeDef *pdev);
uint8_t USBD_CCID_TransmitPacket(USBD_HandleTypeDef *pdev);

#ifdef __cplusplus
}
#endif

#endif /* __USBD_CCID_H */
