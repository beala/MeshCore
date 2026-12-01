#pragma once

#include <Mesh.h>
#include <Arduino.h>
#include <helpers/ClockCal.h>

class VolatileRTCClock : public mesh::RTCClock {
  uint32_t base_time;
  uint64_t accumulator;
  unsigned long prev_millis;
  clockcal::RateTrim trim;
public:
  VolatileRTCClock() { base_time = 1715770351; accumulator = 0; prev_millis = millis(); }   // 15 May 2024, 8:50pm
  uint32_t getCurrentTime() override { return base_time + accumulator/1000; }
  void setCurrentTime(uint32_t time) override { base_time = time; accumulator = 0; prev_millis = millis(); }

  void tick() override {
    unsigned long now = millis();
    uint32_t dt = (uint32_t)(now - prev_millis);
    accumulator += dt;
    int32_t extra = trim.advance(dt);   // the rate trim, in whole milliseconds (slews, never steps)
    if (extra < 0 && (uint64_t)(-(int64_t)extra) > accumulator) extra = -(int32_t)accumulator;
    accumulator += extra;
    prev_millis = now;
  }

  void setRateTrim(int32_t ppb) override { trim.ppb = ppb; }
  bool takesRateTrim() const override { return true; }
  int64_t getTrimPs() const override { return trim.total_ps; }
};

class ArduinoMillis : public mesh::MillisecondClock {
public:
  unsigned long getMillis() override { return millis(); }
};

class StdRNG : public mesh::RNG {
public:
  void begin(long seed) { randomSeed(seed); }
  void random(uint8_t* dest, size_t sz) override {
    for (size_t i = 0; i < sz; i++) {
      dest[i] = (::random(0, 256) & 0xFF);
    }
  }
};
