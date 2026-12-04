#pragma once

#include <Mesh.h>
#include <Arduino.h>
#include <Wire.h>

class AutoDiscoverRTCClock : public mesh::RTCClock {
  mesh::RTCClock* _fallback;

  bool i2c_probe(TwoWire& wire, uint8_t addr);
public:
  AutoDiscoverRTCClock(mesh::RTCClock& fallback) : _fallback(&fallback) { }

  void begin(TwoWire& wire);
  uint32_t getCurrentTime() override;
  void setCurrentTime(uint32_t time) override;

  // the trim reaches the fallback clock, which only tells the time when no RTC chip was found
  void setRateTrim(int32_t ppb) override { _fallback->setRateTrim(ppb); }
  bool takesRateTrim() const override;
  int64_t getTrimPs() const override { return _fallback->getTrimPs(); }
  bool getTimeMs(int64_t* unix_ms) override { return takesRateTrim() && _fallback->getTimeMs(unix_ms); }
  bool adjustMs(int32_t ms) override { return takesRateTrim() && _fallback->adjustMs(ms); }
  bool stepMs(int64_t ms) override { return takesRateTrim() && _fallback->stepMs(ms); }

  void tick() override {
    _fallback->tick();   // is typically VolatileRTCClock, which now needs tick()
  }
};
