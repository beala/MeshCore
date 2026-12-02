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

}  // namespace clockcal
