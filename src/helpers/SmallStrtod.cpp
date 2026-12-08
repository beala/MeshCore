#include "SmallStrtod.h"

#include <float.h>
#include <stdint.h>

static const double POW10[23] = { 1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,  1e10, 1e11,
                                  1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22 };

static bool isSpace(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
static bool isDigit(char c) { return c >= '0' && c <= '9'; }

double small_strtod(const char* s, char** end) {
  const char* p = s;
  while (isSpace(*p)) p++;
  bool neg = false;
  if (*p == '+' || *p == '-') neg = *p++ == '-';

  uint64_t mant = 0;   // the first 19 significant digits
  int sig = 0;         // significant digits taken into mant
  int exp10 = 0;       // the value is mant * 10^exp10
  int digits = 0;      // digits seen at all
  for (; isDigit(*p); p++, digits++) {
    if (sig < 19) {
      if (mant || *p != '0') { mant = mant * 10 + (uint64_t) (*p - '0'); sig++; }
    } else {
      exp10++;   // a digit past the 19th: only its place counts
    }
  }
  if (*p == '.') {
    const char* q = p + 1;
    for (; isDigit(*q); q++, digits++) {
      if (sig < 19) {
        if (mant || *q != '0') { mant = mant * 10 + (uint64_t) (*q - '0'); sig++; }
        exp10--;
      }
    }
    if (digits) p = q;   // "." alone isn't a number
  }
  if (digits == 0) {
    if (end) *end = (char*) s;
    return 0;
  }
  if (*p == 'e' || *p == 'E') {
    const char* q = p + 1;
    bool eneg = false;
    if (*q == '+' || *q == '-') eneg = *q++ == '-';
    if (isDigit(*q)) {
      int e = 0;
      for (; isDigit(*q); q++) if (e < 10000) e = e * 10 + (*q - '0');
      exp10 += eneg ? -e : e;
      p = q;
    }
  }
  if (end) *end = (char*) p;

  double v;
  if (mant == 0) {
    v = 0;
  } else if (sig + exp10 > 308) {   // at least 10^308: treated as too big, so nothing below can reach
    v = DBL_MAX;                      // infinity (-ffast-math may drop any test for infinity)
  } else if (sig + exp10 < -330) {  // below the smallest subnormal
    v = 0;
  } else if (mant <= (1ULL << 53) && exp10 >= -22 && exp10 <= 22) {
    // mant and 10^|exp10| are both exact doubles, so one multiply or divide rounds correctly
    v = exp10 >= 0 ? (double) mant * POW10[exp10] : (double) mant / POW10[-exp10];
  } else {
    v = (double) mant;
    int e = exp10;
    for (; e > 22; e -= 22) v *= 1e22;
    for (; e < -22; e += 22) v /= 1e22;
    v = e >= 0 ? v * POW10[e] : v / POW10[-e];
  }
  return neg ? -v : v;
}

#if defined(NRF52_PLATFORM)
// Stand in for the C library's: the linker then leaves its strtod object (and hex float reader) out.
extern "C" double strtod(const char* s, char** end) { return small_strtod(s, end); }
extern "C" float strtof(const char* s, char** end) {
  double v = small_strtod(s, end);
  if (v > FLT_MAX) return FLT_MAX;   // a float infinity would slip past range checks
  if (v < -FLT_MAX) return -FLT_MAX;
  return (float) v;
}
#endif
