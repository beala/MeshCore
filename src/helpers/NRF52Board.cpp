#if defined(NRF52_PLATFORM)
#include "NRF52Board.h"
#include <helpers/TickMillis.h>
#include <helpers/KeptRam.h>
#include <errno.h>
#include <sys/types.h>
#include <target.h>

#include <bluefruit.h>
#include <nrf_soc.h>
#include <nrf_nvic.h>

#ifdef USE_CC310_HW_CRYPTO
#include <Adafruit_nRFCrypto.h>
#endif

static BLEDfu bledfu;

static void connect_callback(uint16_t conn_handle) {
  (void)conn_handle;
  MESH_DEBUG_PRINTLN("BLE client connected");
}

static void disconnect_callback(uint16_t conn_handle, uint8_t reason) {
  (void)conn_handle;
  (void)reason;

  MESH_DEBUG_PRINTLN("BLE client disconnected");
}

// ---- millis() that wraps cleanly ----
// Linked in place of the core's millis() by -Wl,--wrap=millis (platformio.ini, nrf52_base), so every
// caller gets it: this firmware, RadioLib, Bluefruit. See TickMillis.h for what was wrong.
// Called from the main loop, the Bluefruit task and interrupts: no lock, no loop (see extend()).
// delay() and FreeRTOS's own timers count ticks themselves and were never affected.
#ifdef MILLIS_WRAP_TEST
  // bench: the tick count as millis() sees it starts this many seconds before its wrap
  #define MILLIS_TICK_OFFSET  (0xFFFFFFFFu - (uint32_t)(MILLIS_WRAP_TEST) * configTICK_RATE_HZ)
#else
  #define MILLIS_TICK_OFFSET  0u
#endif

// The heap stops short of the RAM kept through a reset (KeptRam.h). The core's _sbrk() lets it grow
// all the way to the main stack; -Wl,--wrap=_sbrk in nrf52_base puts this in front of it.
extern "C" caddr_t __real__sbrk(int incr);
extern "C" caddr_t __wrap__sbrk(int incr) {
  if (incr > 0 && (char*)__real__sbrk(0) + incr > keptram::base()) {
    errno = ENOMEM;
    return (caddr_t)-1;
  }
  return __real__sbrk(incr);
}

extern "C" uint32_t __real_millis(void);   // the core's, unused but for the build check in begin()

extern "C" uint32_t __wrap_millis(void) {
  static uint32_t state = 0;
  uint32_t seen = __atomic_load_n(&state, __ATOMIC_RELAXED);   // before the tick: see extend()
  uint32_t tick = (uint32_t)xTaskGetTickCount() + MILLIS_TICK_OFFSET;
#ifdef MILLIS_WRAP_TEST_OLD
  (void)seen;
  return (uint32_t)(((uint64_t)tick * 1000) / configTICK_RATE_HZ);   // bench: the core's sum, to see the jump
#else
  uint32_t next;
  uint64_t ticks = tickmillis::extend(seen, tick, next);
  if (next != seen) __atomic_compare_exchange_n(&state, &seen, next, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
  return tickmillis::toMillis(ticks, configTICK_RATE_HZ);
#endif
}

void NRF52Board::begin() {
  startup_reason = BD_STARTUP_NORMAL;
  // If the linker flag that puts __wrap_millis() in place is ever lost, the firmware would build and
  // quietly use the core's millis() again. This reference fails that build instead.
  (void)__real_millis();
  (void)__real__sbrk(0);   // the same for the heap's limit (__wrap__sbrk)

  #ifdef USE_CC310_HW_CRYPTO
    // CC310 TRNG is higher quality and environment-independent vs radio RSSI noise.
    nRFCrypto.begin();
  #endif
}

#ifdef NRF52_POWER_MANAGEMENT
extern uint8_t g_nrf52_shutdown_reason;
#endif

// Reset reason for wokeFromCharger(), captured before anything clears it.
static uint32_t boot_resetreas = 0;
static void __attribute__((constructor(101))) nrf52_boot_resetreas_capture() {
  boot_resetreas = NRF_POWER->RESETREAS;
#ifndef NRF52_POWER_MANAGEMENT
  // the register keeps old bits until cleared (pwrmgtInit() clears it when power management is on)
  NRF_POWER->RESETREAS = 0xFFFFFFFF;
#endif
}

// Stack canaries (-fstack-protector-strong, set in nrf52_base): a function that wrote past the end of
// one of its local buffers calls __stack_chk_fail() when it returns. Note it and reboot, instead of
// running on with a broken stack (which froze radios). The next run reports it in "uptime".
static bool stack_smashed_last_run = false;
static void __attribute__((constructor(101))) nrf52_crash_capture() {
  stack_smashed_last_run = NRF_POWER->GPREGRET2 == CRASH_REASON_STACK_SMASH;
#ifndef NRF52_POWER_MANAGEMENT
  if (stack_smashed_last_run) NRF_POWER->GPREGRET2 = 0;   // else pwrmgtInit() clears it
#endif
}

extern "C" {
// a fixed "terminator" canary: zero, newline and 0xFF bytes stop most string copies. Enough to catch
// overruns, which is all this is for.
uintptr_t __stack_chk_guard = 0x000a0dffu;

__attribute__((noreturn)) void __stack_chk_fail(void) {
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {   // the SoftDevice owns the POWER registers while it runs
    sd_power_gpregret_clr(1, 0xFF);
    sd_power_gpregret_set(1, CRASH_REASON_STACK_SMASH);
    sd_nvic_SystemReset();
  }
  NRF_POWER->GPREGRET2 = CRASH_REASON_STACK_SMASH;
  NVIC_SystemReset();
  while (true) { }
}
}

// Hard faults and hangs. Both used to freeze a radio for good: the default fault handler spins
// forever, so the board neither runs nor reboots, and USB goes with it. Instead, note where the CPU
// was in RAM that a reset leaves alone (KeptRam.h), reboot, and report it in the next "uptime".
// Turn the PC into a source line with: arm-none-eabi-addr2line -e firmware.elf 0x<pc>
#define CRASH_MAGIC      0x43525348u   // "CRSH"
#define CRASH_HARD_FAULT 1
#define CRASH_HUNG       2
#define CRASH_LOOP_STACK 3
struct CrashRecord {
  uint32_t magic, kind, pc, lr, cfsr;
  char task[8];
};
#define crash_rec KEPT_RAM(CrashRecord, CRASH)           // survives the reset
static CrashRecord last_crash;                          // what the run before left
static void __attribute__((constructor(101))) nrf52_fault_capture() {
  if (crash_rec.magic == CRASH_MAGIC) last_crash = crash_rec;
  crash_rec.magic = 0;
}

extern "C" {
#include <FreeRTOS.h>
#include <task.h>

static void recordCrash(uint32_t kind, const uint32_t* frame) {
  crash_rec.kind = kind;
  crash_rec.pc = frame[6];   // the stacked exception frame: r0-r3, r12, lr, pc, xpsr
  crash_rec.lr = frame[5];
  crash_rec.cfsr = SCB->CFSR;
  memset(crash_rec.task, 0, sizeof(crash_rec.task));
  if (xTaskGetSchedulerState() != taskSCHEDULER_NOT_STARTED) {
    const char* name = pcTaskGetName(NULL);
    for (int i = 0; name && name[i] && i < (int)sizeof(crash_rec.task) - 1; i++) crash_rec.task[i] = name[i];
  }
  crash_rec.magic = CRASH_MAGIC;
  NVIC_SystemReset();   // no SoftDevice calls here: an SVC from a fault handler locks up the CPU
}

__attribute__((used)) void nrf52_on_hard_fault(const uint32_t* frame) {
  recordCrash(CRASH_HARD_FAULT, frame);
}

// Pick the stack the exception frame is on (bit 2 of EXC_RETURN) and pass it on
__attribute__((naked)) void HardFault_Handler(void) {
  __asm volatile(
    "tst lr, #4      \n"
    "ite eq          \n"
    "mrseq r0, msp   \n"
    "mrsne r0, psp   \n"
    "b nrf52_on_hard_fault \n");
}

// Hang detector: RTC2 ticks once a second at a priority above everything but the SoftDevice's.
// NRF52Board::loop() resets the count; if the main loop hasn't come round in HANG_SECS, the CPU is
// stuck somewhere (a spin, a deadlock, an interrupt that never returns): note where and reboot.
// It isn't the hardware watchdog because that can't be stopped, and would also run (and reset)
// during a firmware upload through the bootloader.
#define HANG_SECS 30
static volatile uint32_t hang_secs = 0;
static bool hang_armed = false;

__attribute__((used)) void nrf52_on_rtc2(const uint32_t* frame) {
  NRF_RTC2->EVENTS_COMPARE[0] = 0;
  NRF_RTC2->CC[0] = (NRF_RTC2->COUNTER + 8) & 0xFFFFFF;   // 8 Hz ticks: one second
  if (++hang_secs >= HANG_SECS) recordCrash(CRASH_HUNG, frame);
}

__attribute__((naked)) void RTC2_IRQHandler(void) {
  __asm volatile(
    "tst lr, #4      \n"
    "ite eq          \n"
    "mrseq r0, msp   \n"
    "mrsne r0, psp   \n"
    "b nrf52_on_rtc2 \n");
}
}

static void startHangDetector() {
  NRF_RTC2->TASKS_STOP = 1;
  NRF_RTC2->PRESCALER = 4095;   // 32768 / 4096 = 8 Hz
  NRF_RTC2->TASKS_CLEAR = 1;
  NRF_RTC2->CC[0] = 8;
  NRF_RTC2->EVENTS_COMPARE[0] = 0;
  NRF_RTC2->EVTENSET = RTC_EVTEN_COMPARE0_Msk;
  NRF_RTC2->INTENSET = RTC_INTENSET_COMPARE0_Msk;
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {
    sd_nvic_SetPriority(RTC2_IRQn, 2);   // 0, 1 and 4 belong to the SoftDevice
    sd_nvic_ClearPendingIRQ(RTC2_IRQn);
    sd_nvic_EnableIRQ(RTC2_IRQn);
  } else {
    NVIC_SetPriority(RTC2_IRQn, 2);
    NVIC_ClearPendingIRQ(RTC2_IRQn);
    NVIC_EnableIRQ(RTC2_IRQn);
  }
  NRF_RTC2->TASKS_START = 1;
}

static TaskHandle_t loop_task_handle = NULL;
static uint32_t stack_checked_at = 0;

void NRF52Board::loop() {
  hang_secs = 0;
  if (!hang_armed) {   // armed by the first main loop, so long setup work never counts as a hang
    hang_armed = true;
    loop_task_handle = xTaskGetCurrentTaskHandle();
    startHangDetector();
  }
  // The loop task's stack (4 KB, fixed by the core) sits on the heap, and FreeRTOS only checks it at a
  // task switch, so a deep call can run past its end into whatever was allocated below (the radio's
  // RadioLib Module, for one) and crash much later somewhere unrelated. Once a second, see whether the
  // bottom of the stack was ever written; if so, the heap is no longer trustworthy: say so and reboot.
  uint32_t now = millis();
  if (now - stack_checked_at >= 1000) {
    stack_checked_at = now;
    if (uxTaskGetStackHighWaterMark(loop_task_handle) == 0) {
      const uint32_t no_frame[8] = { 0 };   // not a fault: there is no PC worth recording
      recordCrash(CRASH_LOOP_STACK, no_frame);
    }
  }
}

// FreeRTOS fills each task's stack with a pattern when it starts; this counts what was never written
int NRF52Board::getLoopStackFreeMin() const {
  if (loop_task_handle == NULL) return -1;
  return (int)uxTaskGetStackHighWaterMark(loop_task_handle) * (int)sizeof(StackType_t);
}

const char* NRF52Board::getLastCrash() const {
  static char text[96];
  if (last_crash.magic == CRASH_MAGIC && last_crash.kind == CRASH_LOOP_STACK) {
    return "loop stack overflow";
  }
  if (last_crash.magic == CRASH_MAGIC) {
    snprintf(text, sizeof(text), "%s at 0x%08lx (lr 0x%08lx, cfsr 0x%08lx, task %s)",
             last_crash.kind == CRASH_HUNG ? "hung" : "hard fault", (unsigned long)last_crash.pc,
             (unsigned long)last_crash.lr, (unsigned long)last_crash.cfsr, last_crash.task[0] ? last_crash.task : "-");
    return text;
  }
  if (stack_smashed_last_run) return "stack overwrite";
  if (boot_resetreas & POWER_RESETREAS_LOCKUP_Msk) return "CPU lockup (a fault while handling a fault)";
  return NULL;
}

bool NRF52Board::wokeFromCharger() const {
#ifdef POWER_RESETREAS_VBUS_Msk
  const uint32_t other_reasons = POWER_RESETREAS_OFF_Msk | POWER_RESETREAS_RESETPIN_Msk | POWER_RESETREAS_LPCOMP_Msk
      | POWER_RESETREAS_NFC_Msk | POWER_RESETREAS_DIF_Msk | POWER_RESETREAS_SREQ_Msk | POWER_RESETREAS_DOG_Msk
      | POWER_RESETREAS_LOCKUP_Msk;
  if (!(boot_resetreas & POWER_RESETREAS_VBUS_Msk) || (boot_resetreas & other_reasons)) return false;
  #ifdef NRF52_POWER_MANAGEMENT
  // switched off for low battery: let the charger bring it back
  if (g_nrf52_shutdown_reason == SHUTDOWN_REASON_LOW_VOLTAGE || g_nrf52_shutdown_reason == SHUTDOWN_REASON_BOOT_PROTECT) return false;
  #endif
  return true;
#else
  return false;
#endif
}

#ifdef NRF52_POWER_MANAGEMENT
#include "nrf.h"

// Power Management global variables
uint32_t g_nrf52_reset_reason = 0;     // Reset/Startup reason
uint8_t g_nrf52_shutdown_reason = 0;   // Shutdown reason

// Early constructor - runs before SystemInit() clears the registers
// Priority 101 ensures this runs before SystemInit (102) and before
// any C++ static constructors (default 65535)
static void __attribute__((constructor(101))) nrf52_early_reset_capture() {
  g_nrf52_reset_reason = NRF_POWER->RESETREAS;
  g_nrf52_shutdown_reason = NRF_POWER->GPREGRET2;
}

void NRF52Board::pwrmgtInit() {
  if (pwrmgt_initialised) return;
  // Copy early-captured register values
  reset_reason = g_nrf52_reset_reason;
  shutdown_reason = g_nrf52_shutdown_reason;
  boot_voltage_mv = 0;  // Will be set by checkBootVoltage()

  // Clear registers for next boot
  // Note: At this point SoftDevice may or may not be enabled
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {
    sd_power_reset_reason_clr(0xFFFFFFFF);
    sd_power_gpregret_clr(1, 0xFF);
  } else {
    NRF_POWER->RESETREAS = 0xFFFFFFFF;  // Write 1s to clear
    NRF_POWER->GPREGRET2 = 0;
  }

  // Log reset/shutdown info
  if (shutdown_reason != SHUTDOWN_REASON_NONE) {
    MESH_DEBUG_PRINTLN("PWRMGT: Reset = %s (0x%lX); Shutdown = %s (0x%02X)",
      getResetReasonString(reset_reason), (unsigned long)reset_reason,
      getShutdownReasonString(shutdown_reason), shutdown_reason);
  } else {
    MESH_DEBUG_PRINTLN("PWRMGT: Reset = %s (0x%lX)",
      getResetReasonString(reset_reason), (unsigned long)reset_reason);
  }
  pwrmgt_initialised = true;
}

const char* NRF52Board::getResetReasonString(uint32_t reason) {
  if (reason & POWER_RESETREAS_RESETPIN_Msk) return "Reset Pin";
  if (reason & POWER_RESETREAS_DOG_Msk) return "Watchdog";
  if (reason & POWER_RESETREAS_SREQ_Msk) return "Soft Reset";
  if (reason & POWER_RESETREAS_LOCKUP_Msk) return "CPU Lockup";
  #ifdef POWER_RESETREAS_LPCOMP_Msk
    if (reason & POWER_RESETREAS_LPCOMP_Msk) return "Wake from LPCOMP";
  #endif
  #ifdef POWER_RESETREAS_VBUS_Msk
    if (reason & POWER_RESETREAS_VBUS_Msk) return "Wake from VBUS";
  #endif
  #ifdef POWER_RESETREAS_OFF_Msk
    if (reason & POWER_RESETREAS_OFF_Msk) return "Wake from GPIO";
  #endif
  #ifdef POWER_RESETREAS_DIF_Msk
    if (reason & POWER_RESETREAS_DIF_Msk) return "Debug Interface";
  #endif
  return "Cold Boot";
}

const char* NRF52Board::getShutdownReasonString(uint8_t reason) {
  switch (reason) {
    case SHUTDOWN_REASON_NONE:         return "None";
    case SHUTDOWN_REASON_LOW_VOLTAGE:  return "Low Voltage";
    case SHUTDOWN_REASON_USER:         return "User Request";
    case SHUTDOWN_REASON_BOOT_PROTECT: return "Boot Protection";
    case CRASH_REASON_STACK_SMASH:     return "Stack overwrite";
  }
  return "Unknown";
}

bool NRF52Board::checkBootVoltage(const PowerMgtConfig* config) {
  pwrmgtInit();

  // Read boot voltage
  boot_voltage_mv = getBattMilliVolts();
  
  if (config->voltage_bootlock == 0) return true;  // Protection disabled

  // Skip check if externally powered
  if (isExternalPowered()) {
    MESH_DEBUG_PRINTLN("PWRMGT: Boot check skipped (external power)");
    boot_voltage_mv = getBattMilliVolts();
    return true;
  }

  MESH_DEBUG_PRINTLN("PWRMGT: Boot voltage = %u mV (threshold = %u mV)",
      boot_voltage_mv, config->voltage_bootlock);

  // Only trigger shutdown if reading is valid (>1000mV) AND below threshold
  // This prevents spurious shutdowns on ADC glitches or uninitialized reads
  if (boot_voltage_mv > 1000 && boot_voltage_mv < config->voltage_bootlock) {
    MESH_DEBUG_PRINTLN("PWRMGT: Boot voltage too low - entering protective shutdown");

    initiateShutdown(SHUTDOWN_REASON_BOOT_PROTECT);
    return false;  // Should never reach this
  }

  return true;
}

void NRF52Board::initiateShutdown(uint8_t reason) {
  enterSystemOff(reason);
}

void NRF52Board::enterSystemOff(uint8_t reason) {
  MESH_DEBUG_PRINTLN("PWRMGT: Entering SYSTEMOFF (%s)", getShutdownReasonString(reason));

  // Record shutdown reason in GPREGRET2
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {
    sd_power_gpregret_clr(1, 0xFF);
    sd_power_gpregret_set(1, reason);
  } else {
    NRF_POWER->GPREGRET2 = reason;
  }

  // Flush serial buffers
  Serial.flush();
  delay(100);

  // Enter SYSTEMOFF
  if (sd_enabled) {
    uint32_t err = sd_power_system_off();
    if (err == NRF_ERROR_SOFTDEVICE_NOT_ENABLED) {  //SoftDevice not enabled
      sd_enabled = 0;
    }
  }

  if (!sd_enabled) {
    // SoftDevice not available; write directly to POWER->SYSTEMOFF
    NRF_POWER->SYSTEMOFF = POWER_SYSTEMOFF_SYSTEMOFF_Enter;
  }

  // If we get here, something went wrong. Reset to recover.
  NVIC_SystemReset();
}

void NRF52Board::configureVoltageWake(uint8_t ain_channel, uint8_t lpcomp_refsel) {
  pwrmgtWakeArmVbus();
  if (!isPwrMgtInitialised()) {
    MESH_DEBUG_PRINTLN("PWRMGT: LPCOMP wake not armed. Reason: Power Management not initialised");
    return;
  }
  if (!getWakeLpcompSupported()) {
    MESH_DEBUG_PRINTLN("PWRMGT: LPCOMP wake not armed. Reason: LPCOMP unsupported on variant");
    return;
  }
  // LPCOMP is not managed by SoftDevice - direct register access required
  // Halt and disable before reconfiguration
  NRF_LPCOMP->TASKS_STOP = 1;
  NRF_LPCOMP->ENABLE = LPCOMP_ENABLE_ENABLE_Disabled;

  // Select analog input (AIN0-7 maps to PSEL 0-7)
  NRF_LPCOMP->PSEL = ((uint32_t)PWRMGT_LPCOMP_AIN << LPCOMP_PSEL_PSEL_Pos) & LPCOMP_PSEL_PSEL_Msk;

  // Reference: REFSEL (0-6=1/8..7/8, 7=ARef, 8-15=1/16..15/16)
  NRF_LPCOMP->REFSEL = ((uint32_t)lpcomp_refsel << LPCOMP_REFSEL_REFSEL_Pos) & LPCOMP_REFSEL_REFSEL_Msk;

  // Detect UP events (voltage rises above threshold for battery recovery)
  NRF_LPCOMP->ANADETECT = LPCOMP_ANADETECT_ANADETECT_Up;

  // Clear stale events/interrupts before enabling wake
  NRF_LPCOMP->EVENTS_READY = 0;
  NRF_LPCOMP->EVENTS_DOWN = 0;
  NRF_LPCOMP->EVENTS_UP = 0;
  NRF_LPCOMP->EVENTS_CROSS = 0;

  NRF_LPCOMP->INTENCLR = 0xFFFFFFFF;
  NRF_LPCOMP->INTENSET = LPCOMP_INTENSET_UP_Msk;

  // Enable LPCOMP
  NRF_LPCOMP->ENABLE = LPCOMP_ENABLE_ENABLE_Enabled;
  NRF_LPCOMP->TASKS_START = 1;

  // Wait for comparator to settle
  for (uint8_t i = 0; i < 20 && !NRF_LPCOMP->EVENTS_READY; i++) {
    delayMicroseconds(50);
  }

  if (lpcomp_refsel == 7) {
    MESH_DEBUG_PRINTLN("PWRMGT: LPCOMP wake armed (AIN%d, ref=ARef)", PWRMGT_LPCOMP_AIN);
  } else if (lpcomp_refsel <= 6) {
    MESH_DEBUG_PRINTLN("PWRMGT: LPCOMP wake armed (AIN%d, ref=%d/8 VDD)", PWRMGT_LPCOMP_AIN, lpcomp_refsel + 1);
  } else {
    uint8_t ref_num = (uint8_t)((lpcomp_refsel - 8) * 2 + 1);
    MESH_DEBUG_PRINTLN("PWRMGT: LPCOMP wake armed (AIN%d, ref=%d/16 VDD)", PWRMGT_LPCOMP_AIN, ref_num);
  }
}

void NRF52Board::pwrmgtWakeArmVbus() {
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {
    sd_power_usbdetected_enable(1);
  } else {
    NRF_POWER->EVENTS_USBDETECTED = 0;
    NRF_POWER->INTENSET = POWER_INTENSET_USBDETECTED_Msk;
  }
  MESH_DEBUG_PRINTLN("PWRMGT: VBUS wake armed");
}
#endif

void NRF52BoardDCDC::begin() {
  NRF52Board::begin();

  // Enable DC/DC converter for improved power efficiency
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {
    sd_power_dcdc_mode_set(NRF_POWER_DCDC_ENABLE);
  } else {
    NRF_POWER->DCDCEN = 1;
  }
}

bool NRF52Board::isExternalPowered() {
  // Check if SoftDevice is enabled before using its API
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);

  if (sd_enabled) {
    uint32_t usb_status;
    sd_power_usbregstatus_get(&usb_status);
    return (usb_status & POWER_USBREGSTATUS_VBUSDETECT_Msk) != 0;
  } else {
    return (NRF_POWER->USBREGSTATUS & POWER_USBREGSTATUS_VBUSDETECT_Msk) != 0;
  }
}

void NRF52Board::sleep(uint32_t secs) {
  // Clear FPU interrupt flags to avoid insomnia
  // see errata 87 for details https://docs.nordicsemi.com/bundle/errata_nRF52840_Rev3/page/ERR/nRF52840/Rev3/latest/anomaly_840_87.html
  #if (__FPU_USED == 1)
  __set_FPSCR(__get_FPSCR() & ~(0x0000009F)); 
  (void) __get_FPSCR();
  NVIC_ClearPendingIRQ(FPU_IRQn);
  #endif

  // On nRF52, we use event-driven sleep instead of timed sleep
  // The 'secs' parameter is ignored - we wake on any interrupt
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);

  if (sd_enabled) {
    // first call processes pending softdevice events, second call sleeps.
    sd_app_evt_wait();
    sd_app_evt_wait();
  } else {
    // softdevice is disabled, use raw WFE
    __SEV();
    __WFE();
    __WFE();
  }
}

// Temperature from NRF52 MCU
float NRF52Board::getMCUTemperature() {
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) {
    uint32_t err_code;
    int32_t temp;
    err_code = sd_temp_get(&temp);
    if (err_code == NRF_SUCCESS) {
      return (float)temp * 0.25f;
    } else {
      return NAN;
    }
  } else {
    NRF_TEMP->TASKS_START = 1; // Start temperature measurement

    long startTime = millis();
    while (NRF_TEMP->EVENTS_DATARDY == 0) { // Wait for completion. Should complete in 50us
      if(millis() - startTime > 5) {  // To wait 5ms just in case
        NRF_TEMP->TASKS_STOP = 1;
        return NAN;
      }
    }
  }

  NRF_TEMP->EVENTS_DATARDY = 0; // Clear event flag

  int32_t temp = NRF_TEMP->TEMP; // In 0.25 *C units
  NRF_TEMP->TASKS_STOP = 1;

  return temp * 0.25f; // Convert to *C
}

void NRF52Board::shutdownPeripherals() {
  // Power off the display if any
#ifdef DISPLAY_CLASS
  if (display.isOn()) {
    display.turnOff();
  }
#endif
  // Prep LoRa radio for power down
  #ifdef P_LORA_RESET
    digitalWrite(P_LORA_RESET, HIGH);  // preload OUT latch so pinMode can't glitch NRESET low
    pinMode(P_LORA_RESET, OUTPUT);
    digitalWrite(P_LORA_RESET, LOW);   // deliberate hardware reset (datasheet: >=100us)
    delayMicroseconds(200);
    digitalWrite(P_LORA_RESET, HIGH);
  #endif
  #if defined(P_LORA_SCLK) && defined(P_LORA_MISO) && defined(P_LORA_MOSI)
    SPI.setPins(P_LORA_MISO, P_LORA_SCLK, P_LORA_MOSI);
    SPI.begin(); // SPI may not be started on some shutdown paths, need it to shut down radio
  #endif
  #ifdef P_LORA_BUSY
    pinMode(P_LORA_BUSY, INPUT);
    uint32_t started_at = millis();
    while (digitalRead(P_LORA_BUSY) && millis() - started_at < 10) {} //wait for radio to be ready
  #endif
  #ifdef P_LORA_NSS
    pinMode(P_LORA_NSS, OUTPUT);
    digitalWrite(P_LORA_NSS, HIGH);
  #endif
  // Power off LoRa
  radio_driver.powerOff();

  // Keep LoRa inactive during deepsleep
  #ifdef P_LORA_NSS
    digitalWrite(P_LORA_NSS, HIGH);
  #endif

  // Power off GPS if any
  if(sensors.getLocationProvider() != NULL) {
    sensors.getLocationProvider()->stop();
  }

#ifdef USE_CC310_HW_CRYPTO
    nRFCrypto.end();
#endif

  // Flush serial buffers
  Serial.flush();
  delay(100);
}

void NRF52Board::powerOff() {
  shutdownPeripherals();

  // Enter SYSTEMOFF
  uint8_t sd_enabled = 0;
  sd_softdevice_is_enabled(&sd_enabled);
  if (sd_enabled) { // SoftDevice is enabled
    sd_power_system_off();
  } else { // SoftDevice is not enable
    NRF_POWER->SYSTEMOFF = POWER_SYSTEMOFF_SYSTEMOFF_Enter;
  }
}

bool NRF52Board::getBootloaderVersion(char* out, size_t max_len) {
    static const char BOOTLOADER_MARKER[] = "UF2 Bootloader ";
    const uint8_t* flash = (const uint8_t*)0x000FB000; // earliest known info.txt location is 0xFB90B, latest is 0xFCC4B

    for (uint32_t i = 0; i < 0x3000 - (sizeof(BOOTLOADER_MARKER) - 1); i++) {
        if (memcmp(&flash[i], BOOTLOADER_MARKER, sizeof(BOOTLOADER_MARKER) - 1) == 0) {
            const char* ver = (const char*)&flash[i + sizeof(BOOTLOADER_MARKER) - 1];
            size_t len = 0;
            while (len < max_len - 1 && ver[len] != '\0' && ver[len] != ' ' && ver[len] != '\n' && ver[len] != '\r') {
                out[len] = ver[len];
                len++;
            }
            out[len] = '\0';
            return len > 0; // bootloader string is non-empty
        }
    }
    return false;
}

bool NRF52Board::startOTAUpdate(const char *id, char reply[]) {
  // Config the peripheral connection with maximum bandwidth
  // more SRAM required by SoftDevice
  // Note: All config***() function must be called before begin()
  Bluefruit.configPrphBandwidth(BANDWIDTH_MAX);
  Bluefruit.configPrphConn(92, BLE_GAP_EVENT_LENGTH_MIN, 16, 16);

  if (!Bluefruit.begin(1, 0)) return false;

  // Set max power. Accepted values are: -40, -30, -20, -16, -12, -8, -4, 0, 4
  Bluefruit.setTxPower(4);
  // Set the BLE device name
  Bluefruit.setName(ota_name);

  Bluefruit.Periph.setConnectCallback(connect_callback);
  Bluefruit.Periph.setDisconnectCallback(disconnect_callback);

  // To be consistent OTA DFU should be added first if it exists
  bledfu.begin();

  // Set up and start advertising
  // Advertising packet
  Bluefruit.Advertising.addFlags(BLE_GAP_ADV_FLAGS_LE_ONLY_GENERAL_DISC_MODE);
  Bluefruit.Advertising.addTxPower();
  Bluefruit.Advertising.addName();

  /* Start Advertising
    - Enable auto advertising if disconnected
    - Interval:  fast mode = 20 ms, slow mode = 152.5 ms
    - Timeout for fast mode is 30 seconds
    - Start(timeout) with timeout = 0 will advertise forever (until connected)

    For recommended advertising interval
    https://developer.apple.com/library/content/qa/qa1931/_index.html
  */
  Bluefruit.Advertising.restartOnDisconnect(true);
  Bluefruit.Advertising.setInterval(32, 244); // in unit of 0.625 ms
  Bluefruit.Advertising.setFastTimeout(30);   // number of seconds in fast mode
  Bluefruit.Advertising.start(0);             // 0 = Don't stop advertising after n seconds

  uint8_t mac_addr[6];
  memset(mac_addr, 0, sizeof(mac_addr));
  Bluefruit.getAddr(mac_addr);
  sprintf(reply, "OK - mac: %02X:%02X:%02X:%02X:%02X:%02X", mac_addr[5], mac_addr[4], mac_addr[3],
          mac_addr[2], mac_addr[1], mac_addr[0]);

  return true;
}
#endif
