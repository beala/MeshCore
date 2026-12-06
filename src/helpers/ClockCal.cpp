#include "KeptRam.h"
#include "ClockCal.h"
#include <string.h>
#include <math.h>

namespace clockcal {

const char* sourceName(uint8_t s) {
  switch (s) {
    case SRC_RADIO: return "radio";
    case SRC_MESH: return "mesh";
    case SRC_FLEX: return "flex";
    default: return "off";
  }
}

// ---- Flywheel

void Flywheel::reset() {
  _have = false;
  _last_ticks = _last_radio = 0;
  _radio_u = 0;
  _head = _n = 0;
  _seg = _breaks = 0;
}

bool Flywheel::add(uint32_t ticks, uint32_t radio) {
  ticks &= _mask;
  if (!_have) {
    _have = true;
    _last_ticks = ticks;
    _last_radio = radio;
    _radio_u = radio;
    return false;
  }
  uint32_t dt = (ticks - _last_ticks) & _mask;
  uint32_t dr = radio - _last_radio;
  // the count wraps after 2^32 / 32 MHz = 134 s: readings must be closer than that (with margin), and
  // the ratio must be within the possible
  uint64_t expect = (uint64_t)dt * _per;
  bool ok = dt > 0 && expect < 0xF0000000ULL;
  if (ok) {
    int64_t diff = (int64_t)dr - (int64_t)expect;
    // |diff / expect| <= MAX_FAST_PPB
    ok = (diff < 0 ? -diff : diff) * 1000000000LL <= (int64_t)expect * MAX_FAST_PPB;
  }
  _last_ticks = ticks;
  _last_radio = radio;
  if (!ok) {
    bad_dt = dt;
    bad_dr = dr;
    _breaks++;
    _seg++;
    _n = 0;
    _head = 0;
    _radio_u = radio;   // a new time base: catches on the old one no longer compare
    return false;
  }
  _radio_u += dr;
  _dt[_head] = dt;
  _dr[_head] = dr;
  _head = (_head + 1) % PAIRS;
  if (_n < PAIRS) _n++;
  return true;
}

int32_t Flywheel::ppb() const {
  uint64_t t = 0, r = 0;
  for (int i = 0; i < _n; i++) { t += _dt[i]; r += _dr[i]; }
  if (r == 0) return 0;
  // device fast = fewer radio ticks per device tick: (t * per - r) / r
  int64_t num = (int64_t)(t * _per) - (int64_t)r;
  return (int32_t)(num * 1000000000LL / (int64_t)r);
}

// ---- MeshMedian

void MeshMedian::clear() { memset(rows, 0, sizeof(rows)); }

void MeshMedian::add(const uint8_t* id, int idn, int32_t err_hz, uint32_t now_ms) {
  if (idn < 2) return;   // a 1-byte ID is shared by 1 in 256 radios
  int pick = -1, spare = -1;   // spare: a free row, else the one heard least lately
  for (int i = 0; i < ROWS; i++) {
    if (rows[i].used && rows[i].id[0] == id[0] && rows[i].id[1] == id[1]) { pick = i; break; }
    if (!rows[i].used) {
      if (spare < 0 || rows[spare].used) spare = i;
    } else if (spare < 0 || (rows[spare].used && (int32_t)(rows[i].last_ms - rows[spare].last_ms) < 0)) {
      spare = i;
    }
  }
  if (pick < 0) {
    pick = spare;
    Row& r = rows[pick];
    r.used = 1;
    r.id[0] = id[0];
    r.id[1] = id[1];
    r.n = 0;
    r.mean_x16 = 0;
  }
  Row& r = rows[pick];
  int32_t x = err_hz * 16;
  int k = r.n < 8 ? r.n + 1 : 8;
  r.mean_x16 += (x - r.mean_x16) / k;
  if (r.n < 255) r.n++;
  r.last_ms = now_ms;
}

int MeshMedian::used() const {
  int n = 0;
  for (int i = 0; i < ROWS; i++) n += rows[i].used;
  return n;
}

int MeshMedian::median(uint32_t now_ms, uint32_t max_age_ms, float freq_mhz, int32_t* ppb) const {
  int32_t v[ROWS];
  int n = 0;
  for (int i = 0; i < ROWS; i++) {
    const Row& r = rows[i];
    if (!r.used || r.n < MIN_READINGS || now_ms - r.last_ms > max_age_ms) continue;
    // insertion sort
    int j = n++;
    while (j > 0 && v[j - 1] > r.mean_x16) { v[j] = v[j - 1]; j--; }
    v[j] = r.mean_x16;
  }
  if (n == 0 || freq_mhz <= 0) return 0;
  double med_x16 = (n & 1) ? v[n / 2] : 0.5 * ((double)v[n / 2 - 1] + v[n / 2]);
  // err = theirs - ours: ours vs them = -err / f
  *ppb = (int32_t)lround(-med_x16 / 16.0 / freq_mhz * 1000.0);
  return n;
}

// ---- FlexFit

double FlexFit::period() const {
  if (_n < 2) return PERIOD;
  const Catch& a = at(0);
  const Catch& b = at(_n - 1);
  double k = llround((double)(b.t - a.t) / PERIOD);
  if (k < 1) return PERIOD;
  return (double)(b.t - a.t) / k;
}

bool FlexFit::add(int64_t radio_t, uint32_t seg, uint32_t now_ms, int32_t tol) {
  if (_n > 0 && seg != _seg) _n = 0;
  _seg = seg;
  if (_n > 0) {
    const Catch& last = at(_n - 1);
    double p = period();
    double gap = (double)(radio_t - last.t);
    double k = llround(gap / p);
    double off = gap - k * p;
    // the rate is known to MAX_SLOW_PPB from one catch, far better from two
    double allow = tol + fabs(gap) * (_n < 2 ? 2.0 * MAX_SLOW_PPB : 2000.0) * 1e-9;
    if (k < 1 || fabs(off) > allow) {
      // a false catch kept earlier would refuse every real one: after 3 refusals in a row, start over
      if (++_refused < 3) return false;
      _n = 0;
    }
  }
  _refused = 0;
  if (_n == 0) {   // starting over: a new frame 0, and the old scores no longer line up
    _ref = radio_t;
    memset(_hits, 0, sizeof(_hits));
    memset(_tries, 0, sizeof(_tries));
  }
  _c[_head] = { radio_t, now_ms };
  _head = (_head + 1) % CATCHES;
  if (_n < CATCHES) _n++;
  return true;
}

void FlexFit::expire(uint32_t now_ms, uint32_t max_age_ms) {
  while (_n > 0 && now_ms - at(0).ms > max_age_ms) _n--;   // oldest first: at(0) moves on as _n shrinks
}

bool FlexFit::ppb(int32_t* out, uint32_t min_span_s) const {
  if (_n < 3) return false;
  const Catch& a = at(0);
  if ((double)(at(_n - 1).t - a.t) < min_span_s * 32e6) return false;
  // least squares: catch time against frame number (from the oldest)
  double p0 = period();
  double sk = 0, st = 0, skk = 0, skt = 0;
  for (int i = 0; i < _n; i++) {
    double t = (double)(at(i).t - a.t);
    double k = llround(t / p0);
    sk += k; st += t; skk += k * k; skt += k * t;
  }
  double den = _n * skk - sk * sk;
  if (den <= 0) return false;
  double slope = (_n * skt - sk * st) / den;
  *out = (int32_t)lround((slope / PERIOD - 1.0) * 1e9);
  return true;
}

bool FlexFit::next(int64_t radio_t, int64_t* out) const {
  if (_n == 0) return false;
  const Catch& last = at(_n - 1);
  double p = period();
  double k = ceil((double)(radio_t - last.t) / p);
  if (k < 1) k = 1;
  *out = last.t + (int64_t)llround(k * p);
  return true;
}

int FlexFit::phaseOf(int64_t radio_t) const {
  long long k = llround((double)(radio_t - _ref) / period());
  int ph = (int)(k % PHASES);
  return ph < 0 ? ph + PHASES : ph;
}

void FlexFit::score(int phase, bool hit) {
  if (phase < 0 || phase >= PHASES) return;
  if (_tries[phase] == 255) {   // keep the ratio, make room
    _tries[phase] /= 2;
    _hits[phase] /= 2;
  }
  _tries[phase]++;
  if (hit) _hits[phase]++;
}

bool FlexFit::nextBest(int64_t radio_t, int64_t* out, int* phase, int span) const {
  int64_t first;
  if (!next(radio_t, &first)) return false;
  double p = period();
  int p0 = phaseOf(first);
  int best = 0;
  double best_s = -1;
  if (span < 1) span = 1;
  // a frame never tried counts as the channel's average, not as an even bet: on a channel that sends one
  // frame in four an even bet looked better than any frame tried, and the windows went exploring
  double h = 0, n = 0;
  for (int i = 0; i < PHASES; i++) { h += _hits[i]; n += _tries[i]; }
  double avg = (h + 1.0) / (n + 2.0);
  for (int i = 0; i < PHASES; i++) {   // the earliest of the best: ties go to the sooner frame
    double none = 1.0;                 // chance none of the span's frames is sent
    for (int j = 0; j < span; j++) {
      int ph = (p0 + i + j) % PHASES;
      none *= 1.0 - (_hits[ph] + 2.0 * avg) / (_tries[ph] + 2.0);
    }
    double s = 1.0 - none;
    if (s > best_s + 1e-9) { best_s = s; best = i; }
  }
  *out = first + (int64_t)llround(best * p);
  *phase = (p0 + best) % PHASES;
  return true;
}

int64_t FlexFit::lastCatch() const { return _n ? at(_n - 1).t : 0; }
uint32_t FlexFit::lastMillis() const { return _n ? at(_n - 1).ms : 0; }

// ---- SlowOffset

void SlowOffset::update(int32_t target, uint8_t src) {
  if (!_have) { set(target, src); return; }
  _src = src;
  // 1 hour time constant at one update a minute
  _acc += ((double)target - _acc) / 60.0;
  _val = (int32_t)lround(_acc);
}

bool flexFrameInfo(const uint8_t* b4, uint8_t* cycle, uint8_t* frame) {
  uint32_t x = 0;   // bit i = the i-th bit received
  for (int i = 0; i < 32; i++) if (b4[i >> 3] & (0x80 >> (i & 7))) x |= 1UL << i;
  uint32_t r = 0;   // BCH(31,21), generator 0x769, the first bit received the highest power
  for (int i = 0; i < 31; i++) {
    r = (r << 1) | ((x >> i) & 1);
    if (r & 0x400) r ^= 0x769;
  }
  if (r != 0) return false;
  uint32_t sum = (x & 0xF) + ((x >> 4) & 0xF) + ((x >> 8) & 0xF) + ((x >> 12) & 0xF) + ((x >> 16) & 0xF) + ((x >> 20) & 1);
  if ((sum & 0xF) != 0xF) return false;
  uint8_t c = (x >> 4) & 0xF;
  if (c > 14) return false;
  *cycle = c;
  *frame = (x >> 8) & 0x7F;
  return true;
}

int64_t flexClockAhead(int64_t unix_us, uint8_t cycle, uint8_t frame, int ahead_s) {
  const int64_t HOUR = 3600000000LL;
  int64_t sent = (int64_t)cycle * 240000000LL + (int64_t)frame * 1875000LL + FLEX_STAMP_US;   // on the network's clock
  int64_t d = (unix_us + (int64_t)ahead_s * 1000000LL - sent) % HOUR;
  if (d < 0) d += HOUR;
  if (d >= HOUR / 2) d -= HOUR;
  return d;
}

void (*onClockSet)(uint32_t unix_s) = 0;

#if defined(NRF52_PLATFORM)
TimeKeep& timeKeep() { return KEPT_RAM(TimeKeep, TIME); }
#else
static TimeKeep time_keep;
TimeKeep& timeKeep() { return time_keep; }
#endif

int64_t flexFrameMove(uint8_t state, int64_t ahead_us, bool* refused) {
  const int64_t HOUR = 3600000000LL;
  *refused = false;
  if (state == TIME_FLOOR) {
    if (ahead_us > 0 && ahead_us <= 30000000LL) return -ahead_us;   // a little fast: not an hour slow
    return ahead_us > 0 ? HOUR - ahead_us : -ahead_us;              // forward only
  }
  if (state == TIME_SET) {
    int64_t a = ahead_us < 0 ? -ahead_us : ahead_us;
    if (a <= 25 * 60000000LL) return -ahead_us;
  }
  *refused = true;
  return 0;
}

// BCH(31,21) syndrome, generator 0x769, bit 0 received first
static uint32_t bchSyndrome(uint32_t x) {
  uint32_t r = 0;
  for (int i = 0; i < 31; i++) {
    r = (r << 1) | ((x >> i) & 1);
    if (r & 0x400) r ^= 0x769;
  }
  return r;
}
// a block word: up to two bits corrected (*fixed = how many), and the 4-bit checksum over its 21 data bits
static bool flexWord(uint32_t x, uint32_t* out, uint8_t* fixed) {
  x &= 0x7FFFFFFFUL;
  uint8_t n = 0;
  if (bchSyndrome(x) != 0) {
    uint32_t flip = 0;
    for (int i = 0; i < 31 && !flip; i++) if (bchSyndrome(x ^ (1UL << i)) == 0) { flip = 1UL << i; n = 1; }
    for (int i = 1; i < 31 && !flip; i++)
      for (int j = 0; j < i && !flip; j++)
        if (bchSyndrome(x ^ (1UL << i) ^ (1UL << j)) == 0) { flip = (1UL << i) | (1UL << j); n = 2; }
    if (!flip) return false;
    x ^= flip;
  }
  uint32_t sum = (x & 0xF) + ((x >> 4) & 0xF) + ((x >> 8) & 0xF) + ((x >> 12) & 0xF) + ((x >> 16) & 0xF) + ((x >> 20) & 1);
  if ((sum & 0xF) != 0xF) return false;
  *out = x & 0x1FFFFF;
  if (n > *fixed) *fixed = n;
  return true;
}

bool flexTimeWords(const uint8_t* d, FlexTimeWords* out) {
  memset(out, 0, sizeof(*out));
  // block 0 starts 104 bits in (code + A6C6 32, info word 32, second sync 40): 8 words interleaved bit by bit
  uint32_t w[8];
  memset(w, 0, sizeof(w));
  for (int i = 0; i < 256; i++) {
    int b = 104 + i;
    if (d[b >> 3] & (0x80 >> (b & 7))) w[i & 7] |= 1UL << (i >> 3);
  }
  uint32_t biw;
  if (!flexWord(w[0], &biw, &out->fixed)) return false;
  int extra = (biw >> 8) & 3;   // block information words after the first
  bool any = false;
  for (int k = 1; k <= extra; k++) {
    uint32_t x;
    if (!flexWord(w[k], &x, &out->fixed)) continue;
    uint8_t type = (x >> 4) & 7;
    uint16_t sb = (x >> 7) & 0x3FFF;   // s13..s0
    if (type == 1) {
      out->month = (sb >> 10) & 0xF; out->day = (sb >> 5) & 0x1F; out->year = sb & 0x1F;
      out->have_date = any = true;
    } else if (type == 2) {
      out->sec8 = (sb >> 11) & 7; out->minute = (sb >> 5) & 0x3F; out->hour = sb & 0x1F;
      out->have_time = any = true;
    } else if (type == 5 && ((sb & 0xF) == 4 || (sb & 0xF) == 5)) {
      out->sec64 = (sb >> 11) & 7; out->standard = (sb >> 9) & 1; out->zone = (sb >> 4) & 0x1F;
      out->have_zone = any = true;
    }
  }
  return any;
}

bool flexZoneSeconds(uint8_t zone, int32_t* east_s) {
  // table A-19, minutes east of GMT
  static const int16_t M[32] = { 0, 60, 120, 180, 240, 300, 360, 420, 480, 540, 600, 660, 720, 210, 270, 330,
                                 -32768, 345, 390, 570, -210, -660, -600, -540, -480, -420, -360, -300, -240, -180, -120, -60 };
  if (zone > 31 || M[zone] == -32768) return false;
  *east_s = (int32_t)M[zone] * 60;
  return true;
}

bool flexWordsUnix(const FlexTimeWords& w, int ahead_s, int64_t* unix_us) {
  int32_t east;
  if (!w.have_date || !w.have_time || !w.have_zone || !flexZoneSeconds(w.zone, &east)) return false;
  if (w.month < 1 || w.month > 12 || w.day < 1 || w.day > 31 || w.hour > 23 || w.minute > 59) return false;
  int y = 1994 + w.year;
  while (y < 2026) y += 32;
  // days from 1 Jan 1970 (the civil calendar)
  int m = w.month, yy = m <= 2 ? y - 1 : y;
  int era = yy / 400, yoe = yy - era * 400;
  int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + w.day - 1;
  int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  int64_t days = (int64_t)era * 146097 + doe - 719468;
  int64_t local_us = (days * 86400 + w.hour * 3600 + w.minute * 60) * 1000000LL + w.sec8 * 7500000LL + w.sec64 * 937500LL;
  // local standard time is GMT + east; daylight saving time an hour more
  *unix_us = local_us - (int64_t)(east + (w.standard ? 0 : 3600) + ahead_s) * 1000000LL;
  return true;
}

}  // namespace clockcal
