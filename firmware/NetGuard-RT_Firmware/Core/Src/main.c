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
#include "cmsis_os.h"

/* Private includes ----------------------------------------------------------*/
/* USER CODE BEGIN Includes */
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>
/* USER CODE END Includes */

/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */

/* USER CODE END PTD */

/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */

#define HEARTBEAT_TIMEOUT_MS 3000U
#define HEALTH_CHECK_INTERVAL_MS 1000U
#define LINUX_TIMEOUT_MS 5000U
#define FAULT_INJECTION_TEST 0U
#define FAULT_INJECTION_TIME_MS 20000U

/* USER CODE END PD */

/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */

/* USER CODE END PM */

/* Private variables ---------------------------------------------------------*/
IWDG_HandleTypeDef hiwdg;

UART_HandleTypeDef huart2;

/* Definitions for LEDTask */
osThreadId_t LEDTaskHandle;
const osThreadAttr_t LEDTask_attributes = {
  .name = "LEDTask",
  .stack_size = 128 * 4,
  .priority = (osPriority_t) osPriorityNormal,
};
/* Definitions for UARTTask */
osThreadId_t UARTTaskHandle;
const osThreadAttr_t UARTTask_attributes = {
  .name = "UARTTask",
  .stack_size = 512 * 4,
  .priority = (osPriority_t) osPriorityBelowNormal,
};
/* Definitions for SecurityTask */
osThreadId_t SecurityTaskHandle;
const osThreadAttr_t SecurityTask_attributes = {
  .name = "SecurityTask",
  .stack_size = 512 * 4,
  .priority = (osPriority_t) osPriorityAboveNormal,
};
/* Definitions for HealthTask */
osThreadId_t HealthTaskHandle;
const osThreadAttr_t HealthTask_attributes = {
  .name = "HealthTask",
  .stack_size = 512 * 4,
  .priority = (osPriority_t) osPriorityNormal,
};
/* Definitions for SecurityQueue */
osMessageQueueId_t SecurityQueueHandle;
const osMessageQueueAttr_t SecurityQueue_attributes = {
  .name = "SecurityQueue"
};
/* Definitions for AlertQueue */
osMessageQueueId_t AlertQueueHandle;
const osMessageQueueAttr_t AlertQueue_attributes = {
  .name = "AlertQueue"
};
/* Definitions for RxByteQueue */
osMessageQueueId_t RxByteQueueHandle;
const osMessageQueueAttr_t RxByteQueue_attributes = {
  .name = "RxByteQueue"
};
/* Definitions for UARTMutex */
osMutexId_t UARTMutexHandle;
const osMutexAttr_t UARTMutex_attributes = {
  .name = "UARTMutex"
};
/* USER CODE BEGIN PV */

static uint8_t uartRxByte;
static volatile uint32_t uartDroppedBytes = 0;
static volatile uint32_t uartRearmErrors = 0;
static volatile uint32_t uartErrorCount = 0;
static volatile uint32_t uartLastError = 0;

/* Health monitoring variables */

static volatile uint32_t healthUptime = 0;
static volatile uint32_t healthTaskCount = 0;
static volatile uint32_t healthDroppedBytes = 0;
static volatile uint32_t healthUartErrors = 0;
static volatile uint32_t healthRearmErrors = 0;

static _Atomic uint32_t uartHeartbeat = 0;
static _Atomic uint32_t securityHeartbeat = 0;
static _Atomic uint32_t ledHeartbeat = 0;

/* Task health status variables */
static volatile uint32_t uartTaskHealthy = 0;
static volatile uint32_t securityTaskHealthy = 0;
static volatile uint32_t ledTaskHealthy = 0;
static volatile uint32_t systemHealthy = 0;

/* Linux communication monitoring */

static _Atomic uint32_t linuxHeartbeat = 0;
static _Atomic uint32_t linuxHeartbeatReceived = 0;

static volatile uint32_t linuxCommunicationHealthy = 0;

/* Task startup validation */
static _Atomic uint32_t uartTaskStarted = 0;
static _Atomic uint32_t securityTaskStarted = 0;
static _Atomic uint32_t ledTaskStarted = 0;

/* Queue failure counters */
static volatile uint32_t droppedSecurityEvents = 0;
static volatile uint32_t droppedLEDUpdates = 0;

static uint32_t watchdogResetDetected = 0;
static uint32_t resetFlags = 0;
static volatile uint32_t watchdogRefreshCount = 0;

/* USER CODE END PV */

/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
static void MX_GPIO_Init(void);
static void MX_USART2_UART_Init(void);
static void MX_IWDG_Init(void);
void StartLEDTask(void *argument);
void StartUARTTask(void *argument);
void StartSecurityTask(void *argument);
void StartHealthTask(void *argument);

/* USER CODE BEGIN PFP */

/* USER CODE END PFP */

/* Private user code ---------------------------------------------------------*/
/* USER CODE BEGIN 0 */

/* USER CODE END 0 */

/**
  * @brief  The application entry point.
  * @retval int
  */
int main(void)
{

  /* USER CODE BEGIN 1 */

  /* USER CODE END 1 */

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
  MX_USART2_UART_Init();
  MX_IWDG_Init();
  /* USER CODE BEGIN 2 */

  /* Capture reset reason */

  resetFlags = RCC->CSR;

  if (__HAL_RCC_GET_FLAG(RCC_FLAG_IWDGRST) != RESET)
  {
      watchdogResetDetected = 1;
  }
  else
  {
      watchdogResetDetected = 0;
  }

  /* Clear reset flags for the next reset */

  __HAL_RCC_CLEAR_RESET_FLAGS();

  /* USER CODE END 2 */

  /* Init scheduler */
  osKernelInitialize();
  /* Create the mutex(es) */
  /* creation of UARTMutex */
  UARTMutexHandle = osMutexNew(&UARTMutex_attributes);

  /* USER CODE BEGIN RTOS_MUTEX */
  /* add mutexes, ... */
  /* USER CODE END RTOS_MUTEX */

  /* USER CODE BEGIN RTOS_SEMAPHORES */
  /* add semaphores, ... */
  /* USER CODE END RTOS_SEMAPHORES */

  /* USER CODE BEGIN RTOS_TIMERS */
  /* start timers, add new ones, ... */
  /* USER CODE END RTOS_TIMERS */

  /* Create the queue(s) */
  /* creation of SecurityQueue */
  SecurityQueueHandle = osMessageQueueNew (10, sizeof(SecurityEvent_t), &SecurityQueue_attributes);

  /* creation of AlertQueue */
  AlertQueueHandle = osMessageQueueNew (1, sizeof(uint32_t), &AlertQueue_attributes);

  /* creation of RxByteQueue */
  RxByteQueueHandle = osMessageQueueNew (128, sizeof(uint8_t), &RxByteQueue_attributes);

  /* USER CODE BEGIN RTOS_QUEUES */
  /* add queues, ... */
  /* USER CODE END RTOS_QUEUES */

  /* Create the thread(s) */
  /* creation of LEDTask */
  LEDTaskHandle = osThreadNew(StartLEDTask, NULL, &LEDTask_attributes);

  /* creation of UARTTask */
  UARTTaskHandle = osThreadNew(StartUARTTask, NULL, &UARTTask_attributes);

  /* creation of SecurityTask */
  SecurityTaskHandle = osThreadNew(StartSecurityTask, NULL, &SecurityTask_attributes);

  /* creation of HealthTask */
  HealthTaskHandle = osThreadNew(StartHealthTask, NULL, &HealthTask_attributes);

  /* USER CODE BEGIN RTOS_THREADS */
  /* add threads, ... */
  /* USER CODE END RTOS_THREADS */

  /* USER CODE BEGIN RTOS_EVENTS */
  /* add events, ... */
  /* USER CODE END RTOS_EVENTS */

  /* Start scheduler */
  osKernelStart();

  /* We should never get here as control is now taken by the scheduler */

  /* Infinite loop */
  /* USER CODE BEGIN WHILE */
  while (1)
  {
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

  /** Configure the main internal regulator output voltage
  */
  __HAL_RCC_PWR_CLK_ENABLE();
  __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE3);

  /** Initializes the RCC Oscillators according to the specified parameters
  * in the RCC_OscInitTypeDef structure.
  */
  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI|RCC_OSCILLATORTYPE_LSI;
  RCC_OscInitStruct.HSIState = RCC_HSI_ON;
  RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
  RCC_OscInitStruct.LSIState = RCC_LSI_ON;
  RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSI;
  RCC_OscInitStruct.PLL.PLLM = 16;
  RCC_OscInitStruct.PLL.PLLN = 336;
  RCC_OscInitStruct.PLL.PLLP = RCC_PLLP_DIV4;
  RCC_OscInitStruct.PLL.PLLQ = 2;
  RCC_OscInitStruct.PLL.PLLR = 2;
  if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
  {
    Error_Handler();
  }

  /** Initializes the CPU, AHB and APB buses clocks
  */
  RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK|RCC_CLOCKTYPE_SYSCLK
                              |RCC_CLOCKTYPE_PCLK1|RCC_CLOCKTYPE_PCLK2;
  RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
  RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
  RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV2;
  RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;

  if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_2) != HAL_OK)
  {
    Error_Handler();
  }
}

/**
  * @brief IWDG Initialization Function
  * @param None
  * @retval None
  */
static void MX_IWDG_Init(void)
{

  /* USER CODE BEGIN IWDG_Init 0 */

  /* USER CODE END IWDG_Init 0 */

  /* USER CODE BEGIN IWDG_Init 1 */

  /* USER CODE END IWDG_Init 1 */
  hiwdg.Instance = IWDG;
  hiwdg.Init.Prescaler = IWDG_PRESCALER_64;
  hiwdg.Init.Reload = 2499;
  if (HAL_IWDG_Init(&hiwdg) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN IWDG_Init 2 */

  /* USER CODE END IWDG_Init 2 */

}

/**
  * @brief USART2 Initialization Function
  * @param None
  * @retval None
  */
static void MX_USART2_UART_Init(void)
{

  /* USER CODE BEGIN USART2_Init 0 */

  /* USER CODE END USART2_Init 0 */

  /* USER CODE BEGIN USART2_Init 1 */

  /* USER CODE END USART2_Init 1 */
  huart2.Instance = USART2;
  huart2.Init.BaudRate = 115200;
  huart2.Init.WordLength = UART_WORDLENGTH_8B;
  huart2.Init.StopBits = UART_STOPBITS_1;
  huart2.Init.Parity = UART_PARITY_NONE;
  huart2.Init.Mode = UART_MODE_TX_RX;
  huart2.Init.HwFlowCtl = UART_HWCONTROL_NONE;
  huart2.Init.OverSampling = UART_OVERSAMPLING_16;
  if (HAL_UART_Init(&huart2) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN USART2_Init 2 */

  /* USER CODE END USART2_Init 2 */

}

/**
  * @brief GPIO Initialization Function
  * @param None
  * @retval None
  */
static void MX_GPIO_Init(void)
{
  GPIO_InitTypeDef GPIO_InitStruct = {0};
  /* USER CODE BEGIN MX_GPIO_Init_1 */

  /* USER CODE END MX_GPIO_Init_1 */

  /* GPIO Ports Clock Enable */
  __HAL_RCC_GPIOC_CLK_ENABLE();
  __HAL_RCC_GPIOH_CLK_ENABLE();
  __HAL_RCC_GPIOA_CLK_ENABLE();
  __HAL_RCC_GPIOB_CLK_ENABLE();

  /*Configure GPIO pin Output Level */
  HAL_GPIO_WritePin(GPIOA, GPIO_PIN_5, GPIO_PIN_RESET);

  /*Configure GPIO pin : B1_Pin */
  GPIO_InitStruct.Pin = B1_Pin;
  GPIO_InitStruct.Mode = GPIO_MODE_IT_FALLING;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  HAL_GPIO_Init(B1_GPIO_Port, &GPIO_InitStruct);

  /*Configure GPIO pin : PA5 */
  GPIO_InitStruct.Pin = GPIO_PIN_5;
  GPIO_InitStruct.Mode = GPIO_MODE_OUTPUT_PP;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_LOW;
  HAL_GPIO_Init(GPIOA, &GPIO_InitStruct);

  /* USER CODE BEGIN MX_GPIO_Init_2 */

  /* USER CODE END MX_GPIO_Init_2 */
}

/* USER CODE BEGIN 4 */

void HAL_UART_RxCpltCallback(UART_HandleTypeDef *huart)
{
    if (huart->Instance == USART2)
    {
        if (osMessageQueuePut(RxByteQueueHandle,
                              &uartRxByte,
                              0, 0) != osOK)
        {
            uartDroppedBytes++;
        }

        if (HAL_UART_Receive_IT(&huart2,
                               &uartRxByte,
                               1) != HAL_OK)
        {
            uartRearmErrors++;
        }
    }
}

void HAL_UART_ErrorCallback(UART_HandleTypeDef *huart)
{
    if (huart->Instance == USART2)
    {
        uartErrorCount++;
        uartLastError = HAL_UART_GetError(huart);

        if (huart->RxState == HAL_UART_STATE_READY)
        {
            if (HAL_UART_Receive_IT(huart,
                                   &uartRxByte,
                                   1) != HAL_OK)
            {
                uartRearmErrors++;
            }
        }
    }
}

/* USER CODE END 4 */

/* USER CODE BEGIN Header_StartLEDTask */
/**
  * @brief  Function implementing the LEDTask thread.
  * @param  argument: Not used
  * @retval None
  */
/* USER CODE END Header_StartLEDTask */
void StartLEDTask(void *argument)
{
  /* USER CODE BEGIN 5 */
  /* Infinite loop */
	uint32_t severity = 0;
	  uint32_t newSeverity;
	  uint32_t delayTime = 1000;
  for(;;)
  {
#if FAULT_INJECTION_TEST

if (!watchdogResetDetected &&
    HAL_GetTick() >= FAULT_INJECTION_TIME_MS)
{
    osThreadSuspend(osThreadGetId());
}

#endif
	  atomic_store(&ledHeartbeat, HAL_GetTick());
	  atomic_store(&ledTaskStarted, 1U);
	        if (osMessageQueueGet(AlertQueueHandle,
	                             &newSeverity,
	                             NULL, 0) == osOK)
	        {
	            severity = newSeverity;
	        }

	        switch (severity)
	        {
	            case 0:
	                delayTime = 1000;
	                break;

	            case 1:
	                delayTime = 500;
	                break;

	            case 2:
	                delayTime = 250;
	                break;

	            case 3:
	                delayTime = 100;
	                break;

	            default:
	                delayTime = 1000;
	                break;
	        }

	        HAL_GPIO_TogglePin(GPIOA, GPIO_PIN_5);

	        osDelay(delayTime);
  }
  /* USER CODE END 5 */
}

/* USER CODE BEGIN Header_StartUARTTask */
/**
* @brief Function implementing the UARTTask thread.
* @param argument: Not used
* @retval None
*/
/* USER CODE END Header_StartUARTTask */
void StartUARTTask(void *argument)
{
  /* USER CODE BEGIN StartUARTTask */
  /* Infinite loop */
	uint8_t rxData;
	    char rxBuffer[32];

	    uint32_t index = 0;
	    uint8_t overflow = 0;

	    SecurityEvent_t event = {0};

	    unsigned int a, b, c, d;
	    char extra;

	    uint32_t lastDroppedBytes = 0;
	    uint32_t lastErrorCount = 0;

	    /* Start interrupt-based UART reception */

	    if (HAL_UART_Receive_IT(&huart2,
	                           &uartRxByte, 1) != HAL_OK)
	    {
	        uartRearmErrors++;
	    }

	   for (;;)
	   {
		   atomic_store(&uartHeartbeat, HAL_GetTick());
		   atomic_store(&uartTaskStarted, 1U);
		   if (osMessageQueueGet(RxByteQueueHandle,
		                                &rxData,
		                                NULL,
		                                100) == osOK)
		          {
		              if (uartDroppedBytes != lastDroppedBytes)
		              {
		                  overflow = 1;
		                  lastDroppedBytes = uartDroppedBytes;
		              }

		              if (uartErrorCount != lastErrorCount)
		              {
		                  overflow = 1;
		                  lastErrorCount = uartErrorCount;
		              }

		              if (rxData == '\r')
		                  continue;

		              if (rxData == '\n')
		              {
		                  rxBuffer[index] = '\0';

		                  /* Check Linux heartbeat message */

		                  if (!overflow && index == 2 &&
		                      strcmp(rxBuffer, "HB") == 0)
		                  {
		                      atomic_store(&linuxHeartbeat, HAL_GetTick());
		                      atomic_store(&linuxHeartbeatReceived, 1U);

		                      index = 0;
		                      overflow = 0;

		                      continue;
		                  }

		                  if (!overflow &&
		                      index >= 3 &&
		                      rxBuffer[0] >= '1' &&
		                      rxBuffer[0] <= '5' &&
		                      rxBuffer[1] == ',' &&
		                      sscanf(rxBuffer + 2,
		                             "%3u.%3u.%3u.%3u%c",
		                             &a, &b, &c, &d, &extra) == 4 &&
		                      a <= 255 && b <= 255 &&
		                      c <= 255 && d <= 255)
		                  {
		                      event.event_id = rxBuffer[0] - '0';

		                      event.timestamp = HAL_GetTick();

		                      snprintf(event.source_ip,
		                               sizeof(event.source_ip),
		                               "%u.%u.%u.%u",
		                               a, b, c, d);

		                      switch (event.event_id)
		                      {
		                          case 1:
		                              event.severity = 0;
		                              break;

		                          case 2:
		                              event.severity = 2;
		                              break;

		                          case 3:
		                          case 4:

		                          case 5:
		                              event.severity = 3;
		                              break;
		                      }

		                      if (osMessageQueuePut(SecurityQueueHandle,
		                                            &event, 0, 100) != osOK)
		                      {
		                          droppedSecurityEvents++;
		                      }
		                  }

		                  index = 0;
		                  overflow = 0;
		              }
		              else
		              {
		                  if (index < sizeof(rxBuffer) - 1)
		                  {
		                      rxBuffer[index++] = rxData;
		                  }
		                  else
		                  {
		                      overflow = 1;
		                  }
		              }
		          }
	   }
  /* USER CODE END StartUARTTask */
}

/* USER CODE BEGIN Header_StartSecurityTask */
/**
* @brief Function implementing the SecurityTask thread.
* @param argument: Not used
* @retval None
*/
/* USER CODE END Header_StartSecurityTask */
void StartSecurityTask(void *argument)
{
  /* USER CODE BEGIN StartSecurityTask */
  /* Infinite loop */
	 SecurityEvent_t receivedEvent;

	  char buffer[200];

	  const char *attackType;
	  const char *severityText;
  for(;;)
  {
	  atomic_store(&securityHeartbeat, HAL_GetTick());
	  atomic_store(&securityTaskStarted, 1U);

	  if(osMessageQueueGet(SecurityQueueHandle,
	                           &receivedEvent,
	                           NULL,
	                           100) == osOK)
	      {
		  if (osMessageQueuePut(AlertQueueHandle,
		                        &receivedEvent.severity,
		                        0, 100) != osOK)
		  {
		      droppedLEDUpdates++;
		  }
	        switch(receivedEvent.event_id)
	        {
	          case 1:
	            attackType = "Normal Activity";
	            break;

	          case 2:
	            attackType = "Suspicious TCP Flags";
	            break;

	          case 3:
	            attackType = "ICMP Flood";
	            break;

	          case 4:
	            attackType = "Port Scan";

	            break;
	          case 5:
	              attackType = "Modbus Policy Violation";
	              break;
	          default:
	            attackType = "Unknown Event";
	            break;
	        }

	        switch(receivedEvent.severity)
	        {
	          case 0:
	            severityText = "NORMAL";
	            break;

	          case 1:
	            severityText = "LOW";
	            break;

	          case 2:
	            severityText = "MEDIUM";
	            break;

	          case 3:
	            severityText = "HIGH";
	            break;

	          default:
	            severityText = "UNKNOWN";
	            break;
	        }

	        snprintf(buffer, sizeof(buffer),
	                 "\r\n===== SECURITY EVENT =====\r\n"
	                 "Attack Type : %s\r\n"
	                 "Severity    : %s\r\n"
	                 "Source IP   : %s\r\n"
	                 "Timestamp   : %lu ms\r\n",
	                 attackType,
	                 severityText,
	                 receivedEvent.source_ip,
	                 (unsigned long)receivedEvent.timestamp);

	        if (osMutexAcquire(UARTMutexHandle, 100) == osOK)
	        {
	            HAL_UART_Transmit(&huart2,
	                              (uint8_t *)buffer,
	                              strlen(buffer), 100);

	            osMutexRelease(UARTMutexHandle);
	        }
	      }

  }
  /* USER CODE END StartSecurityTask */
}

/* USER CODE BEGIN Header_StartHealthTask */
/**
* @brief Function implementing the HealthTask thread.
* @param argument: Not used
* @retval None
*/
/* USER CODE END Header_StartHealthTask */
void StartHealthTask(void *argument)
{
  /* USER CODE BEGIN StartHealthTask */
  /* Infinite loop */

	uint32_t now;
	    uint32_t uartLast;
	    uint32_t securityLast;
	    uint32_t ledLast;

	    char healthBuffer[384];

	    osDelay(1000);
  for(;;)
  {
	  /* Read task heartbeats */

	        uartLast = atomic_load(&uartHeartbeat);
	        securityLast = atomic_load(&securityHeartbeat);
	        ledLast = atomic_load(&ledHeartbeat);

	        now = HAL_GetTick();

	        /* Collect system diagnostics */

	        healthUptime = now;
	        healthTaskCount = osThreadGetCount();
	        healthDroppedBytes = uartDroppedBytes;
	        healthUartErrors = uartErrorCount;
	        healthRearmErrors = uartRearmErrors;

	        /* Validate task health */

	        uartTaskHealthy =
	            atomic_load(&uartTaskStarted) &&
	            ((now - uartLast) < HEARTBEAT_TIMEOUT_MS);

	        securityTaskHealthy =
	            atomic_load(&securityTaskStarted) &&
	            ((now - securityLast) < HEARTBEAT_TIMEOUT_MS);

	        ledTaskHealthy =
	            atomic_load(&ledTaskStarted) &&
	            ((now - ledLast) < HEARTBEAT_TIMEOUT_MS);

	        systemHealthy = uartTaskHealthy &&
	                        securityTaskHealthy &&
	                        ledTaskHealthy;

	        /* Refresh watchdog */

	        if (systemHealthy)
	        {
	            if (HAL_IWDG_Refresh(&hiwdg) == HAL_OK)
	            {
	                watchdogRefreshCount++;
	            }
	        }

	        /* Check Linux communication health */

	        /* Check Linux communication health */

	        uint32_t hbReceived =
	            atomic_load(&linuxHeartbeatReceived);

	        uint32_t linuxLast =
	            atomic_load(&linuxHeartbeat);

	        uint32_t communicationNow = HAL_GetTick();

	        linuxCommunicationHealthy =
	            hbReceived &&
	            ((communicationNow - linuxLast) < LINUX_TIMEOUT_MS);

	        /* Generate system health report */

	        snprintf(healthBuffer, sizeof(healthBuffer),
	                 "\r\n===== SYSTEM HEALTH =====\r\n"
	                 "Uptime        : %lu ms\r\n"
	                 "UART Task     : %s\r\n"
	                 "Security Task : %s\r\n"
	                 "LED Task      : %s\r\n"
	                 "Linux Link    : %s\r\n"
	                 "System Tasks  : %s\r\n"
	                 "Dropped Bytes : %lu\r\n"
	                 "UART Errors   : %lu\r\n"
	                 "Rearm Errors  : %lu\r\n"
	                 "Dropped Events: %lu\r\n"
	        		"LED Drops     : %lu\r\n"
	        		"Watchdog Reset: %s\r\n"
	        		"IWDG Refresh  : %lu\r\n",

	                 (unsigned long)healthUptime,

	                 uartTaskHealthy ? "OK" : "FAULT",

	                 securityTaskHealthy ? "OK" : "FAULT",

	                 ledTaskHealthy ? "OK" : "FAULT",

	                 linuxCommunicationHealthy ?
	                 "CONNECTED" : "DISCONNECTED",

	                 systemHealthy ? "HEALTHY" : "FAULT",

	                 (unsigned long)healthDroppedBytes,

	                 (unsigned long)healthUartErrors,

	                 (unsigned long)healthRearmErrors,

	                 (unsigned long)droppedSecurityEvents,

					 (unsigned long)droppedLEDUpdates,
					 watchdogResetDetected ? "YES" : "NO",
					 (unsigned long)watchdogRefreshCount);

	        /* Transmit report safely */

	        if (osMutexAcquire(UARTMutexHandle, 100) == osOK)
	        {
	            HAL_UART_Transmit(&huart2,
	                              (uint8_t *)healthBuffer,
	                              strlen(healthBuffer), 100);

	            osMutexRelease(UARTMutexHandle);
	        }

	        osDelay(HEALTH_CHECK_INTERVAL_MS);
  }
  /* USER CODE END StartHealthTask */
}

/**
  * @brief  Period elapsed callback in non blocking mode
  * @note   This function is called  when TIM6 interrupt took place, inside
  * HAL_TIM_IRQHandler(). It makes a direct call to HAL_IncTick() to increment
  * a global variable "uwTick" used as application time base.
  * @param  htim : TIM handle
  * @retval None
  */
void HAL_TIM_PeriodElapsedCallback(TIM_HandleTypeDef *htim)
{
  /* USER CODE BEGIN Callback 0 */

  /* USER CODE END Callback 0 */
  if (htim->Instance == TIM6)
  {
    HAL_IncTick();
  }
  /* USER CODE BEGIN Callback 1 */

  /* USER CODE END Callback 1 */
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
