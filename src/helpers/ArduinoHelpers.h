#pragma once

#include <Mesh.h>
#include <Arduino.h>
#include <helpers/ClockCal.h>

class VolatileRTCClock : public mesh::RTCClock {
  uint32_t base_time;
  uint64_t accumulator;
  unsigned long prev_millis;
  clockcal::RateTrim trim;
  uint32_t hold_ms = 0;   // an adjustment back still to serve: the clock stands still this long
public:
  VolatileRTCClock() { base_time = 1715770351; accumulator = 0; prev_millis = millis(); }   // 15 May 2024, 8:50pm
  uint32_t getCurrentTime() override { return base_time + accumulator/1000; }
  void setCurrentTime(uint32_t time) override { base_time = time; accumulator = 0; prev_millis = millis(); hold_ms = 0;
    if (clockcal::onClockSet) clockcal::onClockSet(time);
  }

  void tick() override {
    unsigned long now = millis();
    uint32_t dt = (uint32_t)(now - prev_millis);
    uint32_t held = hold_ms < dt ? hold_ms : dt;
    hold_ms -= held;
    accumulator += dt - held;
    int32_t extra = trim.advance(dt);   // the rate trim, in whole milliseconds (slews, never steps)
    if (extra < 0 && (uint64_t)(-(int64_t)extra) > accumulator) extra = -(int32_t)accumulator;
    accumulator += extra;
    prev_millis = now;
  }

  void setRateTrim(int32_t ppb) override { trim.ppb = ppb; }
  bool takesRateTrim() const override { return true; }
  int64_t getTrimPs() const override { return trim.total_ps; }
  // the time the clock is heading for: what it reads less any standing still left to do
  bool getTimeMs(int64_t* unix_ms) override {
    tick();
    *unix_ms = (int64_t)base_time * 1000 + (int64_t)accumulator - hold_ms;
    return true;
  }
  bool stepMs(int64_t ms) override {
    tick();
    int64_t t = (int64_t)base_time * 1000 + (int64_t)accumulator - hold_ms + ms;
    if (t < 0) return false;
    base_time = (uint32_t)(t / 1000);
    accumulator = (uint64_t)(t % 1000);
    hold_ms = 0;
    return true;
  }
  bool adjustMs(int32_t ms) override {
    tick();
    if (ms < 0) { hold_ms += (uint32_t)(-(int64_t)ms); return true; }
    uint32_t fwd = (uint32_t)ms;
    uint32_t off = hold_ms < fwd ? hold_ms : fwd;
    hold_ms -= off;
    accumulator += fwd - off;
    return true;
  }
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
