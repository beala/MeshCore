#pragma once
// Clock correction from radio references (docs/clock_calibration.md).
//
// The device clock (nRF52 RTC1 on a 32.768 kHz tuning-fork crystal) drifts with temperature by tens of
// ppm. Its error is measured in two parts:
//   device clock vs the radio crystal  - fast, measured all the time (Flywheel): pairs of readings of the
//                                        LR2021's free-running 32 MHz count taken right at a device tick
//   radio crystal vs a reference       - slow (the crystal is temperature compensated): the median of the
//                                        neighbours' carriers (MeshMedian), or FLEX pager frames (FlexFit)
// The clock that tells the time is then trimmed by the sum. Only the clock: the radio's carrier is never
// moved, so nodes can't pull each other along.
// Signs: ppb, + = runs fast.
#include <stdint.h>
#include <string.h>

namespace clockcal {

enum Source : uint8_t { SRC_NONE = 0, SRC_RADIO = 1, SRC_MESH = 2, SRC_FLEX = 3 };
const char* sourceName(uint8_t s);

static const int32_t MAX_FAST_PPB = 200000;   // a tuning fork far from 25 C reaches tens of ppm; more is a bad read
static const int32_t MAX_SLOW_PPB = 5000;     // a radio crystal (TCXO) vs a reference: a few ppm at most

// Device clock vs the radio crystal from readings (device tick count, radio count) taken at device ticks.
// Each reading pairs with the previous one; a pair that doesn't add up (the count restarted, or readings
// too far apart for the 32 bit count) starts a new segment. The rate is the sum over the last PAIRS good
// pairs. The radio count, unwrapped, is the time base FLEX catches are measured on.
class Flywheel {
public:
  static constexpr int PAIRS = 20;
  // radio ticks per device tick nominal: 32 MHz / 1024 Hz
  explicit Flywheel(uint32_t radio_per_tick = 31250, uint32_t tick_mask = 0xFFFFFF)
    : _per(radio_per_tick), _mask(tick_mask) { reset(); }
  void reset();
  // returns false when this reading starts a new segment
  bool add(uint32_t ticks, uint32_t radio);
  // a reading taken after the count was restarted on purpose: the base for the next pair, not a break
  void anchor(uint32_t ticks, uint32_t radio) { _have = true; _last_ticks = ticks & _mask; _last_radio = radio; _radio_u = radio; }
  bool valid() const { return _n >= 4; }
  int32_t ppb() const;                     // device clock vs radio crystal (valid() first)
  uint32_t pairs() const { return _n; }
  uint32_t breaks() const { return _breaks; }
  uint32_t segment() const { return _seg; }
  bool started() const { return _have; }
  // the unwrapped radio count for a raw count read after the last reading (within the 134 s wrap)
  int64_t unwrap(uint32_t radio) const { return _radio_u + (uint32_t)(radio - _last_radio); }
  int64_t radioNow() const { return _radio_u; }
  uint32_t lastTicks() const { return _last_ticks; }
  uint32_t bad_dt = 0, bad_dr = 0;   // the last pair that broke (reports)
private:
  uint32_t _per, _mask;
  bool _have;
  uint32_t _last_ticks, _last_radio;
  int64_t _radio_u;
  uint32_t _dt[PAIRS], _dr[PAIRS];
  uint8_t _head, _n;
  uint32_t _seg, _breaks;
};

// The neighbours' carriers: per radio (2+ byte ID, keyed by its first 2 bytes) the usual frequency error
// (a plain average for the first 8 readings, then each new one counts 1/8), and the median across radios.
class MeshMedian {
public:
  static constexpr int ROWS = 16;
  static constexpr int MIN_READINGS = 4;
  MeshMedian() { clear(); }
  void clear();
  // err_hz = their carrier - ours, as the radio measured it
  void add(const uint8_t* id, int idn, int32_t err_hz, uint32_t now_ms);
  // our radio crystal vs the median neighbour (ppb); the count of radios heard within max_age_ms with
  // MIN_READINGS+ readings (0: no answer)
  int median(uint32_t now_ms, uint32_t max_age_ms, float freq_mhz, int32_t* ppb) const;
  int used() const;
  struct Row { uint8_t id[2]; uint8_t used; uint8_t n; int32_t mean_x16; uint32_t last_ms; };
  Row rows[ROWS];
};

// FLEX pager frames: every 1.875 s on GPS time. Each catch is the radio count (unwrapped) at a frame's sync
// word. The radio crystal vs FLEX is the slope of catch time against frame number.
class FlexFit {
public:
  static constexpr int CATCHES = 16;
  static constexpr double PERIOD = 1.875 * 32e6;   // radio ticks per frame, nominal
  FlexFit() { clear(); }
  void clear() { _n = 0; _head = 0; _seg = 0; _refused = 0; _ref = 0; memset(_hits, 0, sizeof(_hits)); memset(_tries, 0, sizeof(_tries)); }
  // a catch on flywheel segment seg; returns false if it doesn't sit on the frame grid (|off| > tol ticks)
  // of the catches before it (then it is not kept). A new segment starts over.
  bool add(int64_t radio_t, uint32_t seg, uint32_t now_ms, int32_t tol = 64000);
  // drop catches older than max_age_ms
  void expire(uint32_t now_ms, uint32_t max_age_ms);
  // radio crystal vs FLEX (ppb): needs 3+ catches over min_span_s+
  bool ppb(int32_t* out, uint32_t min_span_s = 3600) const;
  // the first frame's sync at or after radio_t (radio ticks), from the last catch and the fitted period
  bool next(int64_t radio_t, int64_t* at) const;
  int count() const { return _n; }
  uint32_t segment() const { return _seg; }
  int64_t lastCatch() const;
  uint32_t lastMillis() const;
  // Which frames carry traffic: a channel sends some frames of each minute far more often than others
  // (overnight 30 Nov: frames 14-16 of each 32 in 60-70% of minutes, the rest in ~11%). Each frame of
  // the 32 is scored by the windows aimed at it; a catch counts as a hit for its frame.
  static constexpr int PHASES = 32;
  int phaseOf(int64_t radio_t) const;
  void score(int phase, bool hit);
  // the first of `span` frames in a row after radio_t most likely to hold at least one frame (each frame's
  // chance (hits + 1) / (tries + 2): untried frames get a turn; ties go to the sooner)
  bool nextBest(int64_t radio_t, int64_t* at, int* phase, int span = 1) const;
  uint8_t hits(int phase) const { return _hits[phase]; }
  uint8_t tries(int phase) const { return _tries[phase]; }
private:
  struct Catch { int64_t t; uint32_t ms; };
  Catch _c[CATCHES];
  int64_t _ref = 0;   // frame 0 of the phases: the first catch since the catches last started over
  uint8_t _hits[PHASES], _tries[PHASES];
  uint8_t _n, _head, _refused;
  uint32_t _seg;
  double period() const;
  const Catch& at(int i) const { return _c[(_head + CATCHES - _n + i) % CATCHES]; }   // 0 = oldest
};

// The slow offset in use: follows its target with a 1 hour time constant (stepped once per update), so
// one bad estimate can't jump the clock rate. The first value is taken as is.
class SlowOffset {
public:
  void reset() { _have = false; _val = 0; _acc = 0; _src = SRC_NONE; }
  SlowOffset() { reset(); }
  // called once a minute with the best estimate this minute
  void update(int32_t target, uint8_t src);
  void set(int32_t v, uint8_t src) { _val = v; _acc = v; _src = src; _have = true; }
  bool have() const { return _have; }
  int32_t value() const { return _val; }
  uint8_t source() const { return _src; }
private:
  bool _have;
  int32_t _val;
  double _acc;
  uint8_t _src;
};

// The trim applied to the clock: each elapsed interval gains dt * ppb / 1e9. dt in ms times ppb is in
// picoseconds, carried exactly; advance() returns the whole milliseconds to add to the clock (may be < 0).
struct RateTrim {
  int64_t frac_ps = 0;      // not yet a whole millisecond
  int64_t total_ps = 0;     // everything added since start (reports)
  int32_t ppb = 0;
  int32_t advance(uint32_t dt_ms) {
    int64_t add = (int64_t)dt_ms * ppb;
    frac_ps += add;
    total_ps += add;
    int32_t ms = (int32_t)(frac_ps / 1000000000LL);
    frac_ps -= (int64_t)ms * 1000000000LL;
    return ms;
  }
};

}  // namespace clockcal
