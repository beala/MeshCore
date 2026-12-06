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

// FLEX frames also say when they were sent. The frame info word (the 4 bytes after the sync word's repeat,
// bits in the order received) holds the cycle (0-14) and frame (0-127), a BCH(31,21) code and a checksum.
// Frame n of cycle c starts c * 240 s + n * 1.875 s into the hour of the network's clock (GPS time on the
// carrier measured: 18 s ahead of UTC). Only a word with no bit errors is taken: a wrong time is worse
// than none.
bool flexFrameInfo(const uint8_t* b4, uint8_t* cycle, uint8_t* frame);
// frames in the hour
static const int32_t FLEX_HOUR_FRAMES = 15 * 128;
// A clock read unix_us at the moment the radio stamped the frame's sync word: how far the clock is ahead of
// the frame's number (us, within +-30 minutes: the number says nothing of the hour). ahead_s = the
// network's clock minus UTC. The stamp comes 80 bits (50 ms) after the frame starts, plus 0.66 ms in the
// radio (4186 frames against GPS, 30 Nov: sd 15 us).
static const int32_t FLEX_STAMP_US = 50660;
int64_t flexClockAhead(int64_t unix_us, uint8_t cycle, uint8_t frame, int ahead_s);

// How much the clock is known, for moving it to a frame's number (which says nothing of the hour):
//   TIME_UNSET  nothing says the hour: the number is not used
//   TIME_FLOOR  the clock was carried through a reset in RAM, so it is behind by the reset and by less than
//               an hour: it moves forward to the first moment that fits the number
//   TIME_SET    set (by hand, GPS, or FLEX's time words): it moves to the nearest moment that fits, either way
enum TimeState : uint8_t { TIME_UNSET = 0, TIME_FLOOR = 1, TIME_SET = 2 };
// ahead_us from flexClockAhead. Returns the move (us, + forward); 0 with *refused set when the number can't
// say (not set, or so near half an hour out that ahead and behind look alike).
int64_t flexFrameMove(uint8_t state, int64_t ahead_us, bool* refused);

// The date and time a frame carries: block information words in block 0 of frame 0 of a cycle (Motorola
// MC68175 FLEX decoder datasheet, appendix A, tables A-16 to A-19). Local time at the start of that frame.
struct FlexTimeWords {
  bool have_date, have_time, have_zone;
  uint8_t month, day, year;        // year: 0-31, from 1994 modulo 32
  uint8_t hour, minute, sec8;      // sec8: seconds in 7.5 s steps
  uint8_t sec64;                   // from the system word: 64ths of a minute to add
  uint8_t zone;                    // table A-19 code
  bool standard;                   // local standard time (clear: daylight saving, an hour ahead)
  uint8_t fixed;                   // the most bits corrected in any word used (0-2)
};
// d = the bytes a 2-level 1600 bit/s listen gives after the sync word, 48 or more: the speed code and A6C6
// again, the frame info word, the second sync, then block 0 (for a 4-level frame its phase A). Words with
// one or two bit errors are corrected (two leaves no margin: such a frame wants a second that agrees), worse
// are dropped. False when the block info word can't be read or no
// date, time or zone word is there.
bool flexTimeWords(const uint8_t* d, FlexTimeWords* out);
// table A-19: seconds east of GMT; false for the reserved code
bool flexZoneSeconds(uint8_t zone, int32_t* east_s);
// The words as UTC (unix seconds) at the start of the frame. Needs the date, time and zone words. The year is
// taken as the first that fits from 2026 on. ahead_s = the network's clock minus UTC. False when a field
// is out of range.
bool flexWordsUnix(const FlexTimeWords& w, int ahead_s, int64_t* unix_us);

// The clock kept through a reset, in RAM that startup leaves alone: checked by a magic and a sum.
struct TimeKeep {
  uint32_t magic, unix_s, check;
  uint8_t state, pad[3];
  static const uint32_t MAGIC = 0x544B5031;   // "TKP1"
  void put(uint32_t t, uint8_t st) { magic = MAGIC; unix_s = t; state = st; pad[0] = pad[1] = pad[2] = 0; check = sum(); }
  void clear() { magic = 0; check = 0; }
  bool good() const { return magic == MAGIC && check == sum() && state >= TIME_FLOOR && state <= TIME_SET; }
  uint32_t sum() const { return (magic ^ (unix_s * 2654435761UL) ^ ((uint32_t)state << 24)) + 0x5A5A1234UL; }
};
// the one record (on nRF52 in RAM that a reset leaves as it was: KeptRam.h)
TimeKeep& timeKeep();
// a clock earlier than this was never set (the firmware is newer): 1 Jan 2026
static const uint32_t TIME_MIN_SANE = 1767225600UL;
// called by clocks that count time themselves whenever something sets them (0: nobody listening)
extern void (*onClockSet)(uint32_t unix_s);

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
