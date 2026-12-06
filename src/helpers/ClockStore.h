#pragma once

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM
#include <helpers/ClockCal.h>

/**
 * The clock saved to flash now and then, for boards with no clock chip, so that a power cut puts the
 * clock back a few hours instead of to May 2024.
 *
 * At start: if the clock reads earlier than the saved time, it is set to the saved time. That is a
 * floor, not the time: it is behind by up to SAVE_EVERY_S plus however long the power was off, and
 * stays so until an app, GPS or a command sets it. (A reboot, crash or watchdog reset on nRF52 loses
 * nothing: the clock is carried through those in RAM, see ArduinoHelpers.h.)
 *
 * While running: saved when it is SAVE_EVERY_S from the saved time, either way. So four writes a day,
 * plus one when something sets the clock by more than that (the first time an app connects).
 *
 * Setting the clock to before 2026 (clkreboot) deletes the saved time, so that a wrong clock can be
 * got rid of.
 *
 * Does nothing with a clock chip, and nothing in CLOCK_CAL builds, where the radio driver keeps the
 * same file (/clktime, same layout) with more care.
 */
class ClockStore {
  FILESYSTEM* _fs = NULL;
  mesh::RTCClock* _rtc = NULL;
  uint32_t _saved_s = 0;   // what the file holds (0: nothing)
  bool _on = false;

  static ClockStore*& self() { static ClockStore* s = NULL; return s; }
  static void onClockSet(uint32_t unix_s) {
    ClockStore* s = self();
    if (s && s->_on && unix_s < clockcal::TIME_MIN_SANE) s->forget();
  }

  File openWrite(const char* name) {
  #if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
    _fs->remove(name);
    return _fs->open(name, FILE_O_WRITE);
  #elif defined(RP2040_PLATFORM)
    return _fs->open(name, "w");
  #else
    return _fs->open(name, "w", true);
  #endif
  }
  File openRead(const char* name) {
  #if defined(RP2040_PLATFORM)
    return _fs->open(name, "r");
  #else
    return _fs->open(name);
  #endif
  }
  uint32_t read() {
    if (!_fs->exists(FILE_NAME)) return 0;
    uint32_t v[2] = { 0, 0 };
    File f = openRead(FILE_NAME);
    if (!f) return 0;
    bool ok = f.read((uint8_t*)v, sizeof(v)) == (int)sizeof(v);
    f.close();
    return ok && v[0] == clockcal::TimeKeep::MAGIC && v[1] >= clockcal::TIME_MIN_SANE ? v[1] : 0;
  }
  // written beside the old file and renamed, so a power cut leaves one whole file or the other
  bool write(uint32_t unix_s) {
    uint32_t v[2] = { clockcal::TimeKeep::MAGIC, unix_s };
    File f = openWrite(FILE_NEW);
    if (!f) return false;
    bool ok = f.write((const uint8_t*)v, sizeof(v)) == sizeof(v);
    f.close();
    if (!ok) return false;
    if (_fs->exists(FILE_NAME)) _fs->remove(FILE_NAME);
    return _fs->rename(FILE_NEW, FILE_NAME);
  }
  void forget() {
    _fs->remove(FILE_NAME);
    _fs->remove(FILE_NEW);
    _saved_s = 0;
  }

public:
  static constexpr const char* FILE_NAME = "/clktime";
  static constexpr const char* FILE_NEW = "/clktime.new";
  static const uint32_t SAVE_EVERY_S = 6 * 3600;

  ~ClockStore() { if (self() == this) self() = NULL; }

  /** True when a clock reading now_s, whose saved time is saved_s (0: none), should be saved. */
  static bool isDue(uint32_t now_s, uint32_t saved_s) {
    if (now_s < clockcal::TIME_MIN_SANE) return false;   // never set: nothing worth keeping
    uint32_t apart = now_s > saved_s ? now_s - saved_s : saved_s - now_s;
    return saved_s == 0 || apart >= SAVE_EVERY_S;
  }

  /** At start, once the clock has looked for its chip. */
  void begin(FILESYSTEM* fs, mesh::RTCClock& rtc) {
  #if defined(CLOCK_CAL)
    (void)fs; (void)rtc;
  #else
    int64_t ms;
    if (fs == NULL || !rtc.getTimeMs(&ms)) return;   // a clock chip keeps its own time
    _fs = fs; _rtc = &rtc; _on = true;
    _saved_s = read();
    if (_saved_s > rtc.getCurrentTime()) rtc.setCurrentTime(_saved_s);
    self() = this;
    clockcal::onClockSet = &onClockSet;
  #endif
  }

  void loop() {
    if (!_on) return;
    uint32_t now_s = _rtc->getCurrentTime();
    if (!isDue(now_s, _saved_s)) return;
    _saved_s = now_s;   // also when the write fails: try again in SAVE_EVERY_S, not on every pass
    write(now_s);
  }
};
