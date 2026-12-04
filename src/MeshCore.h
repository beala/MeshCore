#pragma once

#include <stdint.h>
#include <stddef.h>
#include <math.h>

#define MAX_HASH_SIZE        8
#define PUB_KEY_SIZE        32
#define PRV_KEY_SIZE        64
#define SEED_SIZE           32
#define SIGNATURE_SIZE      64
#define MAX_ADVERT_DATA_SIZE  32

#define MIN_ACK_PAYLOAD_SIZE  4
#define MAX_ACK_PAYLOAD_SIZE  6

#define CIPHER_KEY_SIZE     16
#define CIPHER_BLOCK_SIZE   16

// V1
#define CIPHER_MAC_SIZE      2
#define PATH_HASH_SIZE       1

#define MAX_PACKET_PAYLOAD  184
#define MAX_GROUP_DATA_LENGTH  (MAX_PACKET_PAYLOAD - CIPHER_BLOCK_SIZE - 3)
#define MAX_PATH_SIZE        64
#define MAX_TRANS_UNIT      255

#if MESH_DEBUG && ARDUINO
  #include <Arduino.h>
  #define MESH_DEBUG_PRINT(F, ...) Serial.printf("DEBUG: " F, ##__VA_ARGS__)
  #define MESH_DEBUG_PRINTLN(F, ...) Serial.printf("DEBUG: " F "\n", ##__VA_ARGS__)
#else
  // Off: the arguments are never evaluated, but a variable kept only for a debug print still counts as used
  template<typename... T> inline void mesh_debug_unused(const T&...) { }
  #define MESH_DEBUG_PRINT(...) do { if (0) mesh_debug_unused(__VA_ARGS__); } while (0)
  #define MESH_DEBUG_PRINTLN(...) do { if (0) mesh_debug_unused(__VA_ARGS__); } while (0)
#endif

#if BRIDGE_DEBUG && ARDUINO
#define BRIDGE_DEBUG_PRINTLN(F, ...) Serial.printf("%s BRIDGE: " F, getLogDateTime(), ##__VA_ARGS__)
#else
#define BRIDGE_DEBUG_PRINTLN(...) {}
#endif

namespace mesh {

#define  BD_STARTUP_NORMAL     0  // getStartupReason() codes
#define  BD_STARTUP_RX_PACKET  1

class MainBoard {
public:
  virtual uint16_t getBattMilliVolts() = 0;
  virtual float getMCUTemperature() { return NAN; }
  virtual bool setAdcMultiplier(float multiplier) { return false; };
  virtual float getAdcMultiplier() const { return 0.0f; }
  virtual const char* getManufacturerName() const = 0;
  virtual void onBeforeTransmit() { }
  virtual void onAfterTransmit() { }
  virtual void reboot() = 0;
  virtual void powerOff() { /* no op */ }
  // Called by example setup() functions to signal that boot is complete.
  // Boards may override to stop a boot-indicator LED sequence or similar.
  // Default no-op: boards that don't care need not implement anything.
  virtual void onBootComplete() { /* no op */ }
  virtual uint32_t getIRQGpio() { return -1; } // not supported. Returns DIO1 (SX1262) and DIO0 (SX127x)
  virtual void sleep(uint32_t secs)  { /* no op */ }
  virtual uint32_t getGpio() { return 0; }
  virtual void setGpio(uint32_t values) {}
  virtual uint8_t getStartupReason() const = 0;
  virtual bool getBootloaderVersion(char* version, size_t max_len) { return false; }
  virtual bool startOTAUpdate(const char* id, char reply[]) { return false; }   // not supported

  // Power management interface (boards with power management override these)
  virtual bool isPwrMgtInitialised() const { return false; }
  virtual bool isExternalPowered() { return false; }
  // True while a board can identify an active battery-charging source.
  virtual bool isChargerActive() { return false; }

  // Optional, source-specific power detection. Boards that can distinguish a USB
  // supply from a solar charger override these; defaults keep every other board
  // unaffected (the generic CLI prints "n/a" when a capability is absent).
  virtual bool hasUsbPowerDetect() const { return false; }
  virtual bool isUsbPowered() { return false; }
  virtual bool hasSolarChargerDetect() const { return false; }
  virtual bool isSolarChargerActive() { return false; }
  virtual uint16_t getBootVoltage() { return 0; }
  virtual bool getWakeLpcompSupported() const { return false; }
  virtual uint32_t getResetReason() const { return 0; }
  virtual const char* getResetReasonString(uint32_t reason) { return "Not available"; }
  virtual uint8_t getShutdownReason() const { return 0; }
  virtual const char* getShutdownReasonString(uint8_t reason) { return "Not available"; }
  /** \brief  why the previous run crashed (e.g. "stack overwrite"), or NULL if it didn't or the board can't tell */
  virtual const char* getLastCrash() const { return NULL; }
  /** \brief  the least free stack the main loop has had since boot, in bytes, or -1 if the board can't tell */
  virtual int getLoopStackFreeMin() const { return -1; }

  virtual bool handleCommand(const char* command, uint32_t sender_timestamp, char* reply) { return false; }

  // Called from the example main loops. Lets a board feed its watchdog and
  // run periodic housekeeping. Default no-op.
  virtual void loop() { /* no op */ }
};

/**
 * An abstraction of the device's Realtime Clock.
*/
class RTCClock {
  uint32_t last_unique;
protected:
  RTCClock() { last_unique = 0; }

public:
  /**
   * \returns  the current time. in UNIX epoch seconds.
  */
  virtual uint32_t getCurrentTime() = 0;

  /**
   * \param time  current time in UNIX epoch seconds.
  */
  virtual void setCurrentTime(uint32_t time) = 0;

  /**
   * override in classes that need to periodically update internal state
   */
  virtual void tick() { /* no op */}

  /**
   * Rate trim (clock correction, helpers/ClockCal.h): the clock gains ppb parts per billion of the time
   * that passes (negative: loses). Only clocks that count time themselves take it.
   */
  virtual void setRateTrim(int32_t ppb) { (void)ppb; }
  virtual bool takesRateTrim() const { return false; }
  /**
   * \returns  picoseconds the trim has added since start (reports)
   */
  virtual int64_t getTrimPs() const { return 0; }
  /**
   * The time to the millisecond (unix ms). Only clocks that count time themselves.
   */
  virtual bool getTimeMs(int64_t* unix_ms) { (void)unix_ms; return false; }
  /**
   * Moves the clock by ms: forward at once, back by standing still that long (it never reads earlier
   * than it has).
   */
  virtual bool adjustMs(int32_t ms) { (void)ms; return false; }
  /**
   * Steps the clock by ms at once, either way (a step back makes it read earlier: only for a clock known wrong).
   */
  virtual bool stepMs(int64_t ms) { (void)ms; return false; }

  uint32_t getCurrentTimeUnique() {
    uint32_t t = getCurrentTime();
    if (t <= last_unique) {
      return ++last_unique;
    }
    return last_unique = t;
  }
};

}
