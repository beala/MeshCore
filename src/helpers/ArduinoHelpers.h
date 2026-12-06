#pragma once

#include <Mesh.h>
#include <Arduino.h>
#include <helpers/ClockCal.h>

// On nRF52 the clock is kept through a reset (a reboot, a crash, the watchdog): it is copied each second
// into RAM that a reset leaves alone (KeptRam.h), and a clock starting up takes it from there. Without this any
// reset put the clock back to May 2024, and other nodes then dropped this node's adverts as older than
// the ones they had already heard. A power cut still loses it. Setting the clock to before 2026
// (clkreboot does) forgets the copy. CLOCK_CAL builds do the same from the radio driver, with more care
// about how far behind the copy is, so it is left to them there.
#if defined(NRF52_PLATFORM) && !defined(CLOCK_CAL)
  #define VOLATILE_CLOCK_KEEP  true
#else
  #define VOLATILE_CLOCK_KEEP  false
#endif

class VolatileRTCClock : public mesh::RTCClock {
  bool keep;
  uint32_t kept_s = 0;
  void keepNow() {
    if (!keep) return;
    uint32_t t = getCurrentTime();
    clockcal::TimeKeep& k = clockcal::timeKeep();
    if (t < clockcal::TIME_MIN_SANE) { if (k.magic) k.clear(); kept_s = 0; }
    else if (t != kept_s) { k.put(t, clockcal::TIME_SET); kept_s = t; }
  }
  uint32_t base_time;
  uint64_t accumulator;
  unsigned long prev_millis;
  clockcal::RateTrim trim;
  uint32_t hold_ms = 0;   // an adjustment back still to serve: the clock stands still this long
public:
  VolatileRTCClock(bool keep_through_reset = VOLATILE_CLOCK_KEEP) : keep(keep_through_reset) {
    base_time = 1715770351; accumulator = 0; prev_millis = millis();   // 15 May 2024, 8:50pm
    if (keep) {
      const clockcal::TimeKeep& k = clockcal::timeKeep();
      if (k.good() && k.unix_s >= clockcal::TIME_MIN_SANE) base_time = k.unix_s;
    }
  }
  uint32_t getCurrentTime() override { return base_time + accumulator/1000; }
  void setCurrentTime(uint32_t time) override { base_time = time; accumulator = 0; prev_millis = millis(); hold_ms = 0;
    keepNow();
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
    keepNow();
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
