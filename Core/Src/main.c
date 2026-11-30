/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file           : main.c
  * @brief          : Main program body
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
/* Includes ------------------------------------------------------------------*/
#include "main.h"
#include "cryp.h"
#include "fatfs.h"
#include "spi.h"
#include "usb_device.h"
#include "usbd_composite.h"
#include "gpio.h"

/* Private includes ----------------------------------------------------------*/
/* USER CODE BEGIN Includes */
#include <stdio.h>
#include <string.h>
#include "apdu_protocol.h"
#include "usb_apdu_transport.h"
#include "ctaphid.h"
/* USER CODE END Includes */

/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */

/* USER CODE END PTD */

/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */

/* USER CODE END PD */

/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */

/* USER CODE END PM */

/* Private variables ---------------------------------------------------------*/

COM_InitTypeDef BspCOMInit;

/* USER CODE BEGIN PV */
/* 32-byte aligned AXI SRAM double-buffers for SPI and CRYP transfers */
__attribute__((aligned(32))) uint8_t g_axi_sram_bufA[16384];
__attribute__((aligned(32))) uint8_t g_axi_sram_bufB[16384];
/* USER CODE END PV */

/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
static void MPU_Config(void);
/* USER CODE BEGIN PFP */
static void Test_Hardware_AES_256_CBC(void);
static void Storage_Init_And_Verify(void);
/* USER CODE END PFP */

/* Private user code ---------------------------------------------------------*/
/* USER CODE BEGIN 0 */
static void Test_Hardware_AES_256_CBC(void)
{
  printf("\r\n--- 1. Verifying Hardware AES-256-CBC CRYP Engine ---\r\n");

  /* NIST AES-256-CBC Known Test Vector */
  __attribute__((aligned(32))) static const uint8_t aes_key[32] = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
    0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
    0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
  };

  __attribute__((aligned(32))) static const uint8_t aes_iv[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
  };

  __attribute__((aligned(32))) static const uint8_t plaintext[32] = "CryptoDongleH753 AES256 Test OK!";
  __attribute__((aligned(32))) uint8_t ciphertext[32] = {0};
  __attribute__((aligned(32))) uint8_t decryptedtext[32] = {0};

  /* Configure CRYP Peripheral for 256-bit AES-CBC */
  hcryp.Init.DataType = CRYP_DATATYPE_8B;
  hcryp.Init.KeySize = CRYP_KEYSIZE_256B;
  hcryp.Init.pKey = (uint32_t *)aes_key;
  hcryp.Init.pInitVect = (uint32_t *)aes_iv;
  hcryp.Init.Algorithm = CRYP_AES_CBC;
  hcryp.Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;

  if (HAL_CRYP_Init(&hcryp) != HAL_OK)
  {
    printf("[ERROR] HAL_CRYP_Init failed!\r\n");
    BSP_LED_On(LED_RED);
    return;
  }

  /* Perform Encryption */
  if (HAL_CRYP_Encrypt(&hcryp, (uint32_t *)plaintext, 32, (uint32_t *)ciphertext, 1000) != HAL_OK)
  {
    printf("[ERROR] HAL_CRYP_Encrypt failed!\r\n");
    BSP_LED_On(LED_RED);
    return;
  }

  /* Re-init with IV for Decryption */
  HAL_CRYP_Init(&hcryp);

  /* Perform Decryption */
  if (HAL_CRYP_Decrypt(&hcryp, (uint32_t *)ciphertext, 32, (uint32_t *)decryptedtext, 1000) != HAL_OK)
  {
    printf("[ERROR] HAL_CRYP_Decrypt failed!\r\n");
    BSP_LED_On(LED_RED);
    return;
  }

  /* Validate Decrypted Data */
  if (memcmp(plaintext, decryptedtext, 32) == 0)
  {
    printf("[SUCCESS] AES-256-CBC Hardware Engine Verification Passed!\r\n");
    BSP_LED_On(LED_GREEN);
  }
  else
  {
    printf("[ERROR] Decrypted payload mismatch!\r\n");
    BSP_LED_On(LED_RED);
  }
}

static void Storage_Init_And_Verify(void)
{
  FRESULT fr;
  DIR dir;

  printf("\r\n--- 2. Initializing Storage Core & FatFs ---\r\n");

  uint8_t retries = 0;
  do {
    fr = f_mount(&USERFatFS, USERPath, 1);
    if (fr == FR_OK) break;
    if (USER_IsFlashBackend() && fr == FR_NO_FILESYSTEM) break;
    HAL_Delay(100);
    retries++;
  } while (retries < 5);

  if (fr == FR_NO_FILESYSTEM && USER_IsFlashBackend())
  {
    BYTE format_work[512];

    printf("[WARN] Internal flash has no valid filesystem; formatting the 1 MiB region and erasing its contents.\r\n");
    fr = f_mkfs(USERPath, FM_ANY | FM_SFD, 0, format_work, sizeof(format_work));
    if (fr == FR_OK)
    {
      fr = f_mount(&USERFatFS, USERPath, 1);
    }
    else
    {
      printf("[ERROR] Internal flash format failed with code %d\r\n", fr);
    }
  }

  if (fr != FR_OK)
  {
    printf("[ERROR] FatFs storage initialization failed with code %d\r\n", fr);
    BSP_LED_On(LED_YELLOW);
    UserDB_Init();
    return;
  }
  printf("[SUCCESS] FatFs mounted %s drive '%s'\r\n",
         USER_IsFlashBackend() ? "internal flash" : "MicroSD", USERPath);

  /* Check/Create /KEYS directory */
  fr = f_opendir(&dir, "/KEYS");
  if (fr == FR_NO_PATH || fr == FR_NO_FILE)
  {
    printf("[INFO] /KEYS directory not found. Creating...\r\n");
    fr = f_mkdir("/KEYS");
    if (fr == FR_OK)
    {
      printf("[SUCCESS] /KEYS directory created successfully.\r\n");
    }
    else
    {
      printf("[ERROR] Failed to create /KEYS directory: %d\r\n", fr);
    }
  }
  else if (fr == FR_OK)
  {
    f_closedir(&dir);
    printf("[INFO] /KEYS directory verified.\r\n");
  }

  /* Check/Create /ENCRYPTED directory */
  fr = f_opendir(&dir, "/ENCRYPTED");
  if (fr == FR_NO_PATH || fr == FR_NO_FILE)
  {
    printf("[INFO] /ENCRYPTED directory not found. Creating...\r\n");
    fr = f_mkdir("/ENCRYPTED");
    if (fr == FR_OK)
    {
      printf("[SUCCESS] /ENCRYPTED directory created successfully.\r\n");
    }
    else
    {
      printf("[ERROR] Failed to create /ENCRYPTED directory: %d\r\n", fr);
    }
  }
  else if (fr == FR_OK)
  {
    f_closedir(&dir);
    printf("[INFO] /ENCRYPTED directory verified.\r\n");
  }

  /* Check/Create /SYSTEM directory for Multi-User PIV database */
  fr = f_opendir(&dir, "/SYSTEM");
  if (fr == FR_NO_PATH || fr == FR_NO_FILE)
  {
    printf("[INFO] /SYSTEM directory not found. Creating...\r\n");
    fr = f_mkdir("/SYSTEM");
    if (fr == FR_OK)
    {
      printf("[SUCCESS] /SYSTEM directory created successfully.\r\n");
    }
    else
    {
      printf("[ERROR] Failed to create /SYSTEM directory: %d\r\n", fr);
    }
  }
  else if (fr == FR_OK)
  {
    f_closedir(&dir);
    printf("[INFO] /SYSTEM directory verified.\r\n");
  }

  /* Initialize Multi-User database */
  UserDB_Init();

  /* Check/Create /FIDO directory for FIDO2 WebAuthn credentials */
  fr = f_opendir(&dir, "/FIDO");
  if (fr == FR_NO_PATH || fr == FR_NO_FILE)
  {
    printf("[INFO] /FIDO directory not found. Creating...\r\n");
    fr = f_mkdir("/FIDO");
    if (fr == FR_OK)
    {
      printf("[SUCCESS] /FIDO directory created successfully.\r\n");
    }
    else
    {
      printf("[ERROR] Failed to create /FIDO directory: %d\r\n", fr);
    }
  }
  else if (fr == FR_OK)
  {
    f_closedir(&dir);
    printf("[INFO] /FIDO directory verified.\r\n");
  }

  /* Load FIDO2 credentials from MicroSD card into RAM now that FatFs is mounted */
  FIDO_LoadCredentials();
}
/* USER CODE END 0 */

/**
  * @brief  The application entry point.
  * @retval int
  */
int main(void)
{

  /* USER CODE BEGIN 1 */

  /* USER CODE END 1 */

  /* MPU Configuration--------------------------------------------------------*/
  MPU_Config();

  /* MCU Configuration--------------------------------------------------------*/

  /* Reset of all peripherals, Initializes the Flash interface and the Systick. */
  HAL_Init();

  /* USER CODE BEGIN Init */

  /* USER CODE END Init */

  /* Configure the system clock */


  SystemClock_Config();

  /* USER CODE BEGIN SysInit */

  /* USER CODE END SysInit */

  /* Initialize all configured peripherals */
  MX_GPIO_Init();
  MX_CRYP_Init();
  MX_SPI1_Init();
  MX_FATFS_Init();
  /* USER CODE BEGIN 2 */
  /* Initialize board LEDs and turn them off initially */
  BSP_LED_Init(LED_GREEN);
  BSP_LED_Init(LED_YELLOW);
  BSP_LED_Init(LED_RED);
  BSP_LED_Off(LED_GREEN);
  BSP_LED_Off(LED_YELLOW);
  BSP_LED_Off(LED_RED);
    BspCOMInit.BaudRate   = 115200;
    BspCOMInit.WordLength = COM_WORDLENGTH_8B;
    BspCOMInit.StopBits   = COM_STOPBITS_1;
    BspCOMInit.Parity     = COM_PARITY_NONE;
    BspCOMInit.HwFlowCtl  = COM_HWCONTROL_NONE;
    BSP_COM_Init(COM1, &BspCOMInit);
    printf("Reached Clock Config.\r\n");

  /* Initialize COM1 port (115200, 8 bits, 1 stop bit, no parity) for debug logging */


  /* 1. Verify AES-256-CBC Hardware CRYP Engine */
  Test_Hardware_AES_256_CBC();

  /* 2. Mount SD card & verify/create required directories */
  Storage_Init_And_Verify();

  /* 3. Initialize USB Subsystem & Composite Stack */
  MX_USB_DEVICE_Init();
  USB_APDU_Init();
  /* USER CODE END 2 */

  /* Initialize leds */
  BSP_LED_Init(LED_GREEN);
  BSP_LED_Init(LED_YELLOW);
  BSP_LED_Init(LED_RED);

  /* Initialize USER push-button, will be used to trigger an interrupt each time it's pressed.*/
  BSP_PB_Init(BUTTON_USER, BUTTON_MODE_EXTI);

  /* Initialize COM1 port (115200, 8 bits (7-bit data + 1 stop bit), no parity */
  BspCOMInit.BaudRate   = 115200;
  BspCOMInit.WordLength = COM_WORDLENGTH_8B;
  BspCOMInit.StopBits   = COM_STOPBITS_1;
  BspCOMInit.Parity     = COM_PARITY_NONE;
  BspCOMInit.HwFlowCtl  = COM_HWCONTROL_NONE;
  if (BSP_COM_Init(COM1, &BspCOMInit) != BSP_ERROR_NONE)
  {
    Error_Handler();
  }

  /* Infinite loop */
  /* USER CODE BEGIN WHILE */
  while (1)
  {
    USBD_COMPOSITE_Task(&hUsbDeviceFS);
    USB_APDU_Task();
    CTAPHID_Task();
    /* USER CODE END WHILE */

    /* USER CODE BEGIN 3 */
  }
  /* USER CODE END 3 */
}

/**
  * @brief System Clock Configuration
  * @retval None
  */
void SystemClock_Config(void)
{
  RCC_OscInitTypeDef RCC_OscInitStruct = {0};
  RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};

  /** Supply configuration update enable
  */
  HAL_PWREx_ConfigSupply(PWR_LDO_SUPPLY);

  /** Configure the main internal regulator output voltage
  */
  __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE2);

  while(!__HAL_PWR_GET_FLAG(PWR_FLAG_VOSRDY)) {}

  /** Initializes the RCC Oscillators according to the specified parameters
  * in the RCC_OscInitTypeDef structure.
  */
  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI|RCC_OSCILLATORTYPE_HSE;
  RCC_OscInitStruct.HSEState = RCC_HSE_BYPASS;
  RCC_OscInitStruct.HSIState = RCC_HSI_DIV1;
  RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
  RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSE;
  RCC_OscInitStruct.PLL.PLLM = 1;
  RCC_OscInitStruct.PLL.PLLN = 24;
  RCC_OscInitStruct.PLL.PLLP = 2;
  RCC_OscInitStruct.PLL.PLLQ = 4;
  RCC_OscInitStruct.PLL.PLLR = 2;
  RCC_OscInitStruct.PLL.PLLRGE = RCC_PLL1VCIRANGE_3;
  RCC_OscInitStruct.PLL.PLLVCOSEL = RCC_PLL1VCOWIDE;
  RCC_OscInitStruct.PLL.PLLFRACN = 0;
  if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
  {
    /* Fallback to HSI (64MHz internal RC) if HSE Bypass is not available */
    RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI;
    RCC_OscInitStruct.HSIState = RCC_HSI_DIV1;
    RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
    RCC_OscInitStruct.HSEState = RCC_HSE_OFF;
    RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
    RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSI;
    RCC_OscInitStruct.PLL.PLLM = 4;
    RCC_OscInitStruct.PLL.PLLN = 12; /* 64 / 4 * 12 = 192 MHz VCO */
    RCC_OscInitStruct.PLL.PLLP = 2;
    RCC_OscInitStruct.PLL.PLLQ = 4;  /* 192 / 4 = 48 MHz USB clock */
    RCC_OscInitStruct.PLL.PLLR = 2;
    RCC_OscInitStruct.PLL.PLLRGE = RCC_PLL1VCIRANGE_3;
    RCC_OscInitStruct.PLL.PLLVCOSEL = RCC_PLL1VCOWIDE;
    RCC_OscInitStruct.PLL.PLLFRACN = 0;
    if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
    {
      Error_Handler();
    }
  }

  /** Initializes the CPU, AHB and APB buses clocks
  */
  RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK|RCC_CLOCKTYPE_SYSCLK
                              |RCC_CLOCKTYPE_PCLK1|RCC_CLOCKTYPE_PCLK2
                              |RCC_CLOCKTYPE_D3PCLK1|RCC_CLOCKTYPE_D1PCLK1;
  RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_HSI;
  RCC_ClkInitStruct.SYSCLKDivider = RCC_SYSCLK_DIV1;
  RCC_ClkInitStruct.AHBCLKDivider = RCC_HCLK_DIV1;
  RCC_ClkInitStruct.APB3CLKDivider = RCC_APB3_DIV1;
  RCC_ClkInitStruct.APB1CLKDivider = RCC_APB1_DIV1;
  RCC_ClkInitStruct.APB2CLKDivider = RCC_APB2_DIV1;
  RCC_ClkInitStruct.APB4CLKDivider = RCC_APB4_DIV1;

  if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_1) != HAL_OK)
  {
    Error_Handler();
  }
}

/* USER CODE BEGIN 4 */

/* USER CODE END 4 */

 /* MPU Configuration */

void MPU_Config(void)
{
  MPU_Region_InitTypeDef MPU_InitStruct = {0};

  /* Disables the MPU */
  HAL_MPU_Disable();

  /** Initializes and configures the Region and the memory to be protected
  */
  MPU_InitStruct.Enable = MPU_REGION_ENABLE;
  MPU_InitStruct.Number = MPU_REGION_NUMBER0;
  MPU_InitStruct.BaseAddress = 0x0;
  MPU_InitStruct.Size = MPU_REGION_SIZE_4GB;
  MPU_InitStruct.SubRegionDisable = 0x87;
  MPU_InitStruct.TypeExtField = MPU_TEX_LEVEL0;
  MPU_InitStruct.AccessPermission = MPU_REGION_NO_ACCESS;
  MPU_InitStruct.DisableExec = MPU_INSTRUCTION_ACCESS_DISABLE;
  MPU_InitStruct.IsShareable = MPU_ACCESS_SHAREABLE;
  MPU_InitStruct.IsCacheable = MPU_ACCESS_NOT_CACHEABLE;
  MPU_InitStruct.IsBufferable = MPU_ACCESS_NOT_BUFFERABLE;

  HAL_MPU_ConfigRegion(&MPU_InitStruct);
  /* Enables the MPU */
  HAL_MPU_Enable(MPU_PRIVILEGED_DEFAULT);

}

/**
  * @brief  This function is executed in case of error occurrence.
  * @retval None
  */
void Error_Handler(void)
{
  /* USER CODE BEGIN Error_Handler_Debug */
  /* User can add his own implementation to report the HAL error return state */
  __disable_irq();
  while (1)
  {
  }
  /* USER CODE END Error_Handler_Debug */
}
#ifdef USE_FULL_ASSERT
/**
  * @brief  Reports the name of the source file and the source line number
  *         where the assert_param error has occurred.
  * @param  file: pointer to the source file name
  * @param  line: assert_param error line source number
  * @retval None
  */
void assert_failed(uint8_t *file, uint32_t line)
{
  /* USER CODE BEGIN 6 */
  /* User can add his own implementation to report the file name and line number,
     ex: printf("Wrong parameters value: file %s on line %d\r\n", file, line) */
  /* USER CODE END 6 */
}
#endif /* USE_FULL_ASSERT */
