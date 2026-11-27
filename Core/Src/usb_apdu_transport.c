/**
  ******************************************************************************
  * @file           : usb_apdu_transport.c
  * @brief          : USB CDC APDU transport buffer & framing state machine.
  ******************************************************************************
  */

/* Includes ------------------------------------------------------------------*/
#include "usb_apdu_transport.h"
#include "apdu_protocol.h"
#include "stm32h7xx_nucleo.h"
#include <stdio.h>
#include <string.h>

/* Private Defines -----------------------------------------------------------*/
#define RX_RING_BUF_SIZE           2048
#define APDU_MAX_FRAME_SIZE        1024

/* Private Variables ---------------------------------------------------------*/
static uint8_t s_rx_ring_buf[RX_RING_BUF_SIZE];
static volatile uint16_t s_rx_head = 0;
static volatile uint16_t s_rx_tail = 0;

static uint8_t s_apdu_rx_frame[APDU_MAX_FRAME_SIZE];
static uint8_t s_apdu_tx_frame[APDU_MAX_FRAME_SIZE];

/* Public Functions ----------------------------------------------------------*/

void USB_APDU_Init(void)
{
  s_rx_head = 0;
  s_rx_tail = 0;
  APDU_Init();
  printf("[USB APDU] USB CDC APDU Transport Initialized.\r\n");
}

/**
  * @brief Callback invoked from USB CDC receive ISR handler.
  */
void USB_APDU_RxCallback(const uint8_t *Buf, uint32_t Len)
{
  if (Buf == NULL || Len == 0) return;

  for (uint32_t i = 0; i < Len; i++)
  {
    uint16_t next_head = (s_rx_head + 1) % RX_RING_BUF_SIZE;
    if (next_head != s_rx_tail)
    {
      s_rx_ring_buf[s_rx_head] = Buf[i];
      s_rx_head = next_head;
    }
    else
    {
      /* Buffer overflow: drop incoming byte */
      break;
    }
  }
}

static uint16_t Get_Rx_Available(void)
{
  if (s_rx_head >= s_rx_tail)
  {
    return s_rx_head - s_rx_tail;
  }
  else
  {
    return RX_RING_BUF_SIZE - s_rx_tail + s_rx_head;
  }
}

static uint8_t Peek_Rx_Byte(uint16_t offset)
{
  uint16_t index = (s_rx_tail + offset) % RX_RING_BUF_SIZE;
  return s_rx_ring_buf[index];
}

static void Consume_Rx_Bytes(uint16_t len)
{
  s_rx_tail = (s_rx_tail + len) % RX_RING_BUF_SIZE;
}

/**
  * @brief Non-blocking task called in the main loop to process APDU frames.
  */
void USB_APDU_Task(void)
{
  uint16_t avail = Get_Rx_Available();
  if (avail < 4)
  {
    return; /* Need at least CLA INS P1 P2 */
  }

  /* APDU framing parsing */
  uint16_t frame_len = 4;
  if (avail >= 5)
  {
    uint8_t lc = Peek_Rx_Byte(4);
    frame_len = 5 + lc;
  }

  if (avail < frame_len)
  {
    return; /* Wait for remaining bytes of APDU frame */
  }

  /* Extract APDU frame into contiguous memory */
  for (uint16_t i = 0; i < frame_len; i++)
  {
    s_apdu_rx_frame[i] = Peek_Rx_Byte(i);
  }
  Consume_Rx_Bytes(frame_len);

  /* Indicate USB Activity */
  BSP_LED_On(LED_YELLOW);

  /* Execute APDU Engine */
  uint16_t resp_len = APDU_ProcessFrame(s_apdu_rx_frame, frame_len, s_apdu_tx_frame, sizeof(s_apdu_tx_frame));

  BSP_LED_Off(LED_YELLOW);

  /* Check status word (last 2 bytes of response) */
  if (resp_len >= 2)
  {
    uint16_t sw = (s_apdu_tx_frame[resp_len - 2] << 8) | s_apdu_tx_frame[resp_len - 1];
    if (sw == 0x9000)
    {
      BSP_LED_On(LED_GREEN);
      BSP_LED_Off(LED_RED);
    }
    else
    {
      BSP_LED_On(LED_RED);
      BSP_LED_Off(LED_GREEN);
    }
  }

  /* Send RAPDU back over USB CDC */
  USB_APDU_SendResponse(s_apdu_tx_frame, resp_len);
}

/**
  * @brief Transmit response packet over USB CDC VCP.
  */
uint8_t USB_APDU_SendResponse(const uint8_t *Buf, uint16_t Len)
{
  if (Buf == NULL || Len == 0) return USBD_FAIL;

  uint32_t timeout = HAL_GetTick() + 100;
  uint8_t result = USBD_BUSY;

  while (HAL_GetTick() < timeout)
  {
    result = CDC_Transmit_FS((uint8_t *)Buf, Len);
    if (result == USBD_OK)
    {
      break;
    }
    HAL_Delay(1);
  }

  return result;
}
