/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file    user_diskio.c
  * @brief   This file includes a diskio driver skeleton to be completed by the user.
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */
/* USER CODE END Header */

#ifdef USE_OBSOLETE_USER_CODE_SECTION_0
/*
 * Warning: the user section 0 is no more in use (starting from CubeMx version 4.16.0)
 * To be suppressed in the future.
 * Kept to ensure backward compatibility with previous CubeMx versions when
 * migrating projects.
 * User code previously added there should be copied in the new user sections before
 * the section contents can be deleted.
 */
/* USER CODE BEGIN 0 */
/* USER CODE END 0 */
#endif

/* USER CODE BEGIN DECL */

/* Includes ------------------------------------------------------------------*/
#include <string.h>
#include <stdio.h>
#include "ff_gen_drv.h"
#include "main.h"
#include "spi.h"
#include "stm32h7xx_hal_flash.h"
#include "stm32h7xx_hal_flash_ex.h"

/* Private typedef -----------------------------------------------------------*/
/* Private define ------------------------------------------------------------*/
#define SD_CS_LOW()   HAL_GPIO_WritePin(SD_CS_GPIO_Port, SD_CS_Pin, GPIO_PIN_RESET)
#define SD_CS_HIGH()  HAL_GPIO_WritePin(SD_CS_GPIO_Port, SD_CS_Pin, GPIO_PIN_SET)
#define FLASH_DISK_BASE             (0x08100000UL)
#define FLASH_DISK_SIZE             (1024UL * 1024UL)
#define FLASH_DISK_SECTOR_COUNT     (FLASH_DISK_SIZE / 512UL)
#define FLASH_SECTORS_PER_ERASE     (FLASH_SECTOR_SIZE / 512UL)
#define FLASHWORD_SIZE              (FLASH_NB_32BITWORD_IN_FLASHWORD * sizeof(uint32_t))

/* SD Card Commands */
#define CMD0   (0)         /* GO_IDLE_STATE */
#define CMD1   (1)         /* SEND_OP_COND (MMC) */
#define ACMD41 (41 | 0x80) /* SEND_OP_COND (SDC) */
#define CMD8   (8)         /* SEND_IF_COND */
#define CMD9   (9)         /* SEND_CSD */
#define CMD10  (10)        /* SEND_CID */
#define CMD12  (12)        /* STOP_TRANSMISSION */
#define CMD16  (16)        /* SET_BLOCKLEN */
#define CMD17  (17)        /* READ_SINGLE_BLOCK */
#define CMD18  (18)        /* READ_MULTIPLE_BLOCK */
#define CMD23  (23)        /* SET_BLOCK_COUNT */
#define ACMD23 (23 | 0x80) /* SET_WR_BLK_ERASE_COUNT */
#define CMD24  (24)        /* WRITE_BLOCK */
#define CMD25  (25)        /* WRITE_MULTIPLE_BLOCK */
#define CMD55  (55)        /* APP_CMD */
#define CMD58  (58)        /* READ_OCR */

/* Card type flags */
#define CT_MMC    0x01
#define CT_SD1    0x02
#define CT_SD2    0x04
#define CT_SDC    (CT_SD1 | CT_SD2)
#define CT_BLOCK  0x08

/* Private variables ---------------------------------------------------------*/
/* Disk status */
static volatile DSTATUS Stat = STA_NOINIT;
static uint8_t CardType = 0;
static uint8_t FlashBackend = 0;
static uint8_t FlashCacheValid = 0;
static uint8_t FlashCacheDirty = 0;
static DWORD FlashCacheSector = 0;
static uint8_t FlashCache[FLASH_SECTOR_SIZE] __attribute__((aligned(32)));

static int Flash_FlushCache(void)
{
  FLASH_EraseInitTypeDef erase = {0};
  uint32_t sector_error = 0xFFFFFFFFUL;
  uint32_t offset;
  uint32_t byte_index;
  HAL_StatusTypeDef status;

  if (!FlashCacheValid || !FlashCacheDirty) return 1;

  if (HAL_FLASH_Unlock() != HAL_OK) return 0;

  erase.TypeErase = FLASH_TYPEERASE_SECTORS;
  erase.Banks = FLASH_BANK_2;
  erase.Sector = FlashCacheSector;
  erase.NbSectors = 1;
  erase.VoltageRange = FLASH_VOLTAGE_RANGE_3;
  status = HAL_FLASHEx_Erase(&erase, &sector_error);

  if (status == HAL_OK && sector_error == 0xFFFFFFFFUL)
  {
    for (offset = 0; offset < FLASH_SECTOR_SIZE; offset += FLASHWORD_SIZE)
    {
      for (byte_index = 0; byte_index < FLASHWORD_SIZE; byte_index++)
      {
        if (FlashCache[offset + byte_index] != 0xFFU) break;
      }
      if (byte_index == FLASHWORD_SIZE) continue;

      status = HAL_FLASH_Program(
          FLASH_TYPEPROGRAM_FLASHWORD,
          FLASH_DISK_BASE + FlashCacheSector * FLASH_SECTOR_SIZE + offset,
          (uint32_t)&FlashCache[offset]);
      if (status != HAL_OK) break;
    }
  }

  if (HAL_FLASH_Lock() != HAL_OK) status = HAL_ERROR;
  if (status != HAL_OK) return 0;

  FlashCacheDirty = 0;
  return 1;
}

static int Flash_LoadEraseSector(DWORD sector)
{
  if (FlashCacheValid && FlashCacheSector == sector) return 1;
  if (!Flash_FlushCache()) return 0;

  memcpy(FlashCache,
         (const void *)(FLASH_DISK_BASE + sector * FLASH_SECTOR_SIZE),
         FLASH_SECTOR_SIZE);
  FlashCacheSector = sector;
  FlashCacheValid = 1;
  FlashCacheDirty = 0;
  return 1;
}

static DRESULT Flash_Read(BYTE *buff, DWORD sector, UINT count)
{
  UINT copied;
  DWORD erase_sector;
  UINT sector_offset;
  UINT chunk;

  if (!count || sector >= FLASH_DISK_SECTOR_COUNT ||
      count > FLASH_DISK_SECTOR_COUNT - sector)
  {
    return RES_PARERR;
  }

  while (count > 0)
  {
    erase_sector = sector / FLASH_SECTORS_PER_ERASE;
    sector_offset = (sector % FLASH_SECTORS_PER_ERASE) * 512U;
    chunk = FLASH_SECTOR_SIZE - sector_offset;
    if (chunk > count * 512U) chunk = count * 512U;

    if (FlashCacheValid && FlashCacheSector == erase_sector)
    {
      memcpy(buff, &FlashCache[sector_offset], chunk);
    }
    else
    {
      if (!Flash_LoadEraseSector(erase_sector)) return RES_ERROR;
      memcpy(buff, &FlashCache[sector_offset], chunk);
    }

    copied = chunk / 512U;
    buff += chunk;
    sector += copied;
    count -= copied;
  }

  return RES_OK;
}

static DRESULT Flash_Write(const BYTE *buff, DWORD sector, UINT count)
{
  DWORD erase_sector;
  UINT sector_offset;
  UINT chunk;

  if (!count || sector >= FLASH_DISK_SECTOR_COUNT ||
      count > FLASH_DISK_SECTOR_COUNT - sector)
  {
    return RES_PARERR;
  }

  while (count > 0)
  {
    erase_sector = sector / FLASH_SECTORS_PER_ERASE;
    sector_offset = (sector % FLASH_SECTORS_PER_ERASE) * 512U;
    chunk = FLASH_SECTOR_SIZE - sector_offset;
    if (chunk > count * 512U) chunk = count * 512U;

    if (!Flash_LoadEraseSector(erase_sector)) return RES_ERROR;
    if (memcmp(&FlashCache[sector_offset], buff, chunk) != 0)
    {
      memcpy(&FlashCache[sector_offset], buff, chunk);
      FlashCacheDirty = 1;
    }

    buff += chunk;
    sector += chunk / 512U;
    count -= chunk / 512U;
  }

  return RES_OK;
}

uint8_t USER_IsFlashBackend(void)
{
  return (FlashBackend && !(Stat & STA_NOINIT));
}

/* Helper SPI functions */
static uint8_t SPI_RxByte(void)
{
  uint8_t dummy = 0xFF, rx = 0xFF;
  HAL_StatusTypeDef status = HAL_SPI_TransmitReceive(&hspi1, &dummy, &rx, 1, 100);
  if (status != HAL_OK)
  {
    __HAL_SPI_CLEAR_OVRFLAG(&hspi1);
    __HAL_SPI_CLEAR_EOTFLAG(&hspi1);
    __HAL_SPI_CLEAR_TXTFFLAG(&hspi1);
    hspi1.State = HAL_SPI_STATE_READY;
  }
  return rx;
}

static void SPI_TxByte(uint8_t data)
{
  uint8_t rx;
  HAL_SPI_TransmitReceive(&hspi1, &data, &rx, 1, 100);
}

static void SPI_RxBuffer(uint8_t *buff, UINT count)
{
  for (UINT i = 0; i < count; i++)
  {
    buff[i] = SPI_RxByte();
  }
}

static void SPI_TxBuffer(const uint8_t *buff, UINT count)
{
  for (UINT i = 0; i < count; i++)
  {
    SPI_TxByte(buff[i]);
  }
}

static int SD_ReadyWait(void)
{
  uint8_t res;
  uint32_t tickstart = HAL_GetTick();
  do
  {
    res = SPI_RxByte();
    if (res == 0xFF) return 1;
  } while ((HAL_GetTick() - tickstart) < 500);
  return 0;
}

static void SD_Deselect(void)
{
  SD_CS_HIGH();
  SPI_RxByte(); /* Extra dummy clock to release bus */
}

static int SD_Select(void)
{
  SD_CS_LOW();
  SPI_RxByte(); /* Extra dummy clock */
  if (SD_ReadyWait()) return 1;
  SD_Deselect();
  return 0;
}

static uint8_t SD_SendCmd(uint8_t cmd, uint32_t arg)
{
  uint8_t res, n;

  if (cmd & 0x80)
  {
    cmd &= 0x7F;
    res = SD_SendCmd(CMD55, 0);
    if (res > 1) return res;
  }

  /* Select card */
  SD_Deselect();
  if (cmd != CMD0)
  {
    if (!SD_Select()) return 0xFF;
  }
  else
  {
    SD_CS_LOW();
    SPI_RxByte();
  }

  SPI_TxByte((uint8_t)(cmd | 0x40));
  SPI_TxByte((uint8_t)(arg >> 24));
  SPI_TxByte((uint8_t)(arg >> 16));
  SPI_TxByte((uint8_t)(arg >> 8));
  SPI_TxByte((uint8_t)arg);

  n = 0x01;
  if (cmd == CMD0) n = 0x95;
  if (cmd == CMD8) n = 0x87;
  SPI_TxByte(n);

  if (cmd == CMD12) SPI_RxByte();

  n = 10;
  do
  {
    res = SPI_RxByte();
  } while ((res & 0x80) && --n);

  return res;
}

static void SD_SelectSpeed(uint32_t prescaler)
{
  HAL_SPI_DeInit(&hspi1);
  hspi1.Init.BaudRatePrescaler = prescaler;
  HAL_SPI_Init(&hspi1);
  __HAL_SPI_ENABLE(&hspi1);
}

static int SD_RxDataBlock(BYTE *buff, UINT bcnt)
{
  uint8_t token;
  uint32_t tickstart = HAL_GetTick();

  do
  {
    token = SPI_RxByte();
  } while ((token == 0xFF) && (HAL_GetTick() - tickstart) < 200);

  if (token != 0xFE) return 0;

  SPI_RxBuffer(buff, bcnt);
  SPI_RxByte(); /* CRC byte 1 */
  SPI_RxByte(); /* CRC byte 2 */

  return 1;
}

#if _USE_WRITE == 1
static int SD_TxDataBlock(const BYTE *buff, uint8_t token)
{
  uint8_t resp;

  if (!SD_ReadyWait()) return 0;

  SPI_TxByte(token);

  if (token != 0xFD)
  {
    SPI_TxBuffer(buff, 512);
    SPI_TxByte(0xFF); /* CRC byte 1 */
    SPI_TxByte(0xFF); /* CRC byte 2 */

    resp = SPI_RxByte();
    if ((resp & 0x1F) != 0x05) return 0;

    /* Wait for card to finish internal flash programming while CS is asserted */
    if (!SD_ReadyWait()) return 0;
  }

  return 1;
}
#endif

/* USER CODE END DECL */

/* Private function prototypes -----------------------------------------------*/
DSTATUS USER_initialize (BYTE pdrv);
DSTATUS USER_status (BYTE pdrv);
DRESULT USER_read (BYTE pdrv, BYTE *buff, DWORD sector, UINT count);
#if _USE_WRITE == 1
  DRESULT USER_write (BYTE pdrv, const BYTE *buff, DWORD sector, UINT count);
#endif /* _USE_WRITE == 1 */
#if _USE_IOCTL == 1
  DRESULT USER_ioctl (BYTE pdrv, BYTE cmd, void *buff);
#endif /* _USE_IOCTL == 1 */

Diskio_drvTypeDef  USER_Driver =
{
  USER_initialize,
  USER_status,
  USER_read,
#if  _USE_WRITE
  USER_write,
#endif  /* _USE_WRITE == 1 */
#if  _USE_IOCTL == 1
  USER_ioctl,
#endif /* _USE_IOCTL == 1 */
};

/* Private functions --------------------------------------------------------- */

/**
  * @brief  Initializes a Drive
  * @param  pdrv: Physical drive number (0..)
  * @retval DSTATUS: Operation status
  */
DSTATUS USER_initialize (
	BYTE pdrv           /* Physical drive nmuber to identify the drive */
)
{
  /* USER CODE BEGIN INIT */
  uint8_t n, cmd, ty, ocr[4];
  uint32_t tickstart;

  if (pdrv != 0) return STA_NOINIT;

  if (FlashBackend && !Flash_FlushCache())
  {
    Stat = STA_NOINIT;
    return Stat;
  }

  Stat = STA_NOINIT;
  FlashBackend = 0;
  CardType = 0;

  SD_SelectSpeed(SPI_BAUDRATEPRESCALER_256);

  /* 2. Pulse CS HIGH with >80 clock cycles */
  SD_Deselect();
  for (n = 20; n; n--) SPI_RxByte();

  ty = 0;
  /* 3. Send CMD0 (GO_IDLE_STATE) with retries */
  uint8_t cmd0_res = 0xFF;
  for (n = 10; n > 0; n--)
  {
    cmd0_res = SD_SendCmd(CMD0, 0);
    if (cmd0_res == 1) break;
    HAL_Delay(10);
  }

  if (cmd0_res == 1)
  {
    tickstart = HAL_GetTick();
    /* 4. Send CMD8 (SEND_IF_COND) */
    uint8_t cmd8_res = SD_SendCmd(CMD8, 0x1AA);
    if (cmd8_res == 1)
    {
      for (n = 0; n < 4; n++) ocr[n] = SPI_RxByte();
      if (ocr[2] == 0x01 && ocr[3] == 0xAA)
      {
        /* ACMD41 with HCS (0x40000000) */
        while ((HAL_GetTick() - tickstart) < 1000)
        {
          if (SD_SendCmd(ACMD41, 1UL << 30) == 0) break;
        }
        uint32_t acmd41_time = HAL_GetTick() - tickstart;
        /* Check CCS bit via CMD58 */
        if (acmd41_time < 1000 && SD_SendCmd(CMD58, 0) == 0)
        {
          for (n = 0; n < 4; n++) ocr[n] = SPI_RxByte();
          ty = (ocr[0] & 0x40) ? (CT_SD2 | CT_BLOCK) : CT_SD2;
        }
      }
    }
    else
    {
      /* SD v1.x or MMC */
      cmd = (SD_SendCmd(ACMD41, 0) <= 1) ? ACMD41 : CMD1;
      while ((HAL_GetTick() - tickstart) < 1000)
      {
        if (SD_SendCmd(cmd, 0) == 0) break;
      }
      if ((HAL_GetTick() - tickstart) < 1000)
      {
        ty = (cmd == ACMD41) ? CT_SD1 : CT_MMC;
      }
    }
  }

  CardType = ty;
  SD_Deselect();

  if (ty)
  {
    FlashBackend = 0;
    Stat &= ~STA_NOINIT;
    if (!(ty & CT_BLOCK))
    {
      SD_SendCmd(CMD16, 512);
    }
    /* 5. Dynamic Prescaler: Switch to Prescaler 16 for high-speed data transfer */
    SD_SelectSpeed(SPI_BAUDRATEPRESCALER_16);
  }
  else
  {
    FlashBackend = 1;
    FlashCacheValid = 0;
    FlashCacheDirty = 0;
    Stat = 0;
    printf("[STORAGE] SD card not detected; using internal flash fallback\r\n");
  }

  return Stat;
  /* USER CODE END INIT */
}

/**
  * @brief  Gets Disk Status
  * @param  pdrv: Physical drive number (0..)
  * @retval DSTATUS: Operation status
  */
DSTATUS USER_status (
	BYTE pdrv       /* Physical drive number to identify the drive */
)
{
  /* USER CODE BEGIN STATUS */
  if (pdrv != 0) return STA_NOINIT;
  return Stat;
  /* USER CODE END STATUS */
}

/**
  * @brief  Reads Sector(s)
  * @param  pdrv: Physical drive number (0..)
  * @param  *buff: Data buffer to store read data
  * @param  sector: Sector address (LBA)
  * @param  count: Number of sectors to read (1..128)
  * @retval DRESULT: Operation result
  */
DRESULT USER_read (
	BYTE pdrv,      /* Physical drive nmuber to identify the drive */
	BYTE *buff,     /* Data buffer to store read data */
	DWORD sector,   /* Sector address in LBA */
	UINT count      /* Number of sectors to read */
)
{
  /* USER CODE BEGIN READ */
  if (pdrv != 0 || !count) return RES_PARERR;
  if (Stat & STA_NOINIT) return RES_NOTRDY;
  if (FlashBackend) return Flash_Read(buff, sector, count);

  if (!(CardType & CT_BLOCK)) sector *= 512;

  if (count == 1)
  {
    if ((SD_SendCmd(CMD17, sector) == 0) && SD_RxDataBlock(buff, 512))
    {
      count = 0;
    }
  }
  else
  {
    if (SD_SendCmd(CMD18, sector) == 0)
    {
      do
      {
        if (!SD_RxDataBlock(buff, 512)) break;
        buff += 512;
      } while (--count);
      SD_SendCmd(CMD12, 0);
    }
  }

  SD_Deselect();

  return count ? RES_ERROR : RES_OK;
  /* USER CODE END READ */
}

/**
  * @brief  Writes Sector(s)
  * @param  pdrv: Physical drive number (0..)
  * @param  *buff: Data to be written
  * @param  sector: Sector address (LBA)
  * @param  count: Number of sectors to write (1..128)
  * @retval DRESULT: Operation result
  */
#if _USE_WRITE == 1
DRESULT USER_write (
	BYTE pdrv,          /* Physical drive nmuber to identify the drive */
	const BYTE *buff,   /* Data to be written */
	DWORD sector,       /* Sector address in LBA */
	UINT count          /* Number of sectors to write */
)
{
  /* USER CODE BEGIN WRITE */
  if (pdrv != 0 || !count) return RES_PARERR;
  if (Stat & STA_NOINIT) return RES_NOTRDY;
  if (Stat & STA_PROTECT) return RES_WRPRT;
  if (FlashBackend) return Flash_Write(buff, sector, count);

  if (!(CardType & CT_BLOCK)) sector *= 512;

  if (count == 1)
  {
    if ((SD_SendCmd(CMD24, sector) == 0) && SD_TxDataBlock(buff, 0xFE))
    {
      count = 0;
    }
  }
  else
  {
    if (CardType & CT_SDC) SD_SendCmd(ACMD23, count);
    if (SD_SendCmd(CMD25, sector) == 0)
    {
      do
      {
        if (!SD_TxDataBlock(buff, 0xFC)) break;
        buff += 512;
      } while (--count);
      if (!SD_TxDataBlock(0, 0xFD)) count = 1;
    }
  }

  SD_Deselect();

  return count ? RES_ERROR : RES_OK;
  /* USER CODE END WRITE */
}
#endif /* _USE_WRITE == 1 */

/**
  * @brief  I/O control operation
  * @param  pdrv: Physical drive number (0..)
  * @param  cmd: Control code
  * @param  *buff: Buffer to send/receive control data
  * @retval DRESULT: Operation result
  */
#if _USE_IOCTL == 1
DRESULT USER_ioctl (
	BYTE pdrv,      /* Physical drive nmuber (0..) */
	BYTE cmd,       /* Control code */
	void *buff      /* Buffer to send/receive control data */
)
{
  /* USER CODE BEGIN IOCTL */
  DRESULT res;
  BYTE n, csd[16];
  DWORD csize;

  if (pdrv != 0) return RES_PARERR;
  if (Stat & STA_NOINIT) return RES_NOTRDY;

  if (FlashBackend)
  {
    switch (cmd)
    {
    case CTRL_SYNC:
      return Flash_FlushCache() ? RES_OK : RES_ERROR;

    case GET_SECTOR_COUNT:
      *(DWORD *)buff = FLASH_DISK_SECTOR_COUNT;
      return RES_OK;

    case GET_SECTOR_SIZE:
      *(WORD *)buff = 512;
      return RES_OK;

    case GET_BLOCK_SIZE:
      *(DWORD *)buff = FLASH_SECTORS_PER_ERASE;
      return RES_OK;

    default:
      return RES_PARERR;
    }
  }

  res = RES_ERROR;

  switch (cmd)
  {
  case CTRL_SYNC:
    if (SD_Select())
    {
      if (SD_ReadyWait())
      {
        res = RES_OK;
      }
      SD_Deselect();
    }
    break;

  case GET_SECTOR_COUNT:
    if ((SD_SendCmd(CMD9, 0) == 0) && SD_RxDataBlock(csd, 16))
    {
      if ((csd[0] >> 6) == 1)
      {
        csize = csd[9] + ((DWORD)csd[8] << 8) + ((DWORD)(csd[7] & 63) << 16) + 1;
        *(DWORD*)buff = csize << 10;
      }
      else
      {
        n = (csd[5] & 15) + ((csd[10] & 128) >> 7) + ((csd[9] & 3) << 1) + 2;
        csize = (csd[8] >> 6) + ((DWORD)csd[7] << 2) + ((DWORD)(csd[6] & 3) << 10) + 1;
        *(DWORD*)buff = csize << (n - 9);
      }
      res = RES_OK;
    }
    break;

  case GET_SECTOR_SIZE:
    *(WORD*)buff = 512;
    res = RES_OK;
    break;

  case GET_BLOCK_SIZE:
    *(DWORD*)buff = 1;
    res = RES_OK;
    break;

  default:
    res = RES_PARERR;
    break;
  }

  SD_Deselect();
  return res;
  /* USER CODE END IOCTL */
}
#endif /* _USE_IOCTL == 1 */
