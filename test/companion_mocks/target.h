#pragma once
// The companion firmware's board globals (board, radio_driver, rtc_clock, sensors), for building
// examples/companion_radio on a PC: test/fuzz/fuzz_companion.cpp. Nothing here touches hardware.
// Calls that never return on a radio (reboot, power off, OTA) throw HarnessStop, so the code after
// them never runs as if they had returned.

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/ArduinoHelpers.h>
#include <helpers/SensorManager.h>
#include <helpers/KeyValueStore.h>
#include <deque>
#include <vector>

#define RADIOLIB_ERR_NONE 0

struct HarnessStop { const char* why; };

class HostBoard : public mesh::MainBoard {
  float _adc = 0;
public:
  uint16_t getBattMilliVolts() override { return 3912; }
  const char* getManufacturerName() const override { return "Host test board"; }
  void reboot() override { throw HarnessStop{"reboot"}; }
  void powerOff() override { throw HarnessStop{"power off"}; }
  void sleep(uint32_t) override { }
  uint8_t getStartupReason() const override { return 0; }
  bool startOTAUpdate(const char*, char reply[]) override { strcpy(reply, "OK"); throw HarnessStop{"ota"}; }
  bool setAdcMultiplier(float m) override { _adc = m; return true; }
  float getAdcMultiplier() const override { return _adc; }
  float getMCUTemperature() override { return 21.5f; }
  bool wokeFromCharger() const { return false; }
  void setInhibitSleep(bool) { }
  void attachDynamicPrefs(KeyValueStore*) { }
};

// The radio: hands out queued packets, and keeps what the companion sends
class HostRadio : public mesh::Radio {
public:
  std::deque<std::vector<uint8_t>> rx;   // what the radio "hears" next
  std::vector<std::vector<uint8_t>> sent;
  uint32_t n_sent = 0, n_recv = 0;
  bool boosted = false;

  int recvRaw(uint8_t* bytes, int sz) override {
    if (rx.empty()) return 0;
    std::vector<uint8_t> f = rx.front();
    rx.pop_front();
    int n = (int) f.size() < sz ? (int) f.size() : sz;
    if (n > 0) memcpy(bytes, f.data(), n);
    n_recv++;
    return n;
  }
  uint32_t getEstAirtimeFor(int len) override { return 10 + len; }
  float packetScore(float, int) override { return 1.0f; }
  bool startSendRaw(const uint8_t* bytes, int len) override {
    if (sent.size() < 64) sent.emplace_back(bytes, bytes + len);
    n_sent++;
    return true;
  }
  bool isSendComplete() override { return true; }
  void onSendFinished() override { }
  bool isInRecvMode() const override { return true; }
  float getLastRSSI() const override { return -80; }
  float getLastSNR() const override { return 5; }

  // what the companion calls on the board's radio wrapper
  void setParams(float, float, uint8_t, uint8_t) { }
  void setTxPower(int8_t) { }
  void setTxLedEnabled(bool) { }
  bool setRxBoostedGainMode(bool en) { boosted = en; return true; }
  bool getRxBoostedGainMode() const { return boosted; }
  uint32_t getPacketsSent() const { return n_sent; }
  uint32_t getPacketsRecv() const { return n_recv; }
  uint32_t getPacketsRecvErrors() const { return 0; }
  uint32_t getRngSeed() { return 12345; }
  void powerOff() { }
  int16_t benchFskTx(float, float, float, const uint8_t*, uint8_t, uint8_t, const uint8_t*, uint16_t) { return 0; }
  int16_t benchOokTx(float, uint32_t, const uint8_t*, int) { return 0; }
};

inline HostBoard board;
inline HostRadio radio_driver;
inline VolatileRTCClock rtc_clock;
inline SensorManager sensors;

mesh::LocalIdentity radio_new_identity();   // defined by the harness: a fixed key, so runs replay
