#pragma once
// Just enough Arduino for running the CLI code on a PC (env:native_cli)

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include "Stream.h"

using std::isnan;

inline uint32_t g_mock_millis = 0;
#ifdef MOCK_MILLIS_TICK   // each read moves time on a little, so code that waits on millis() gets out
inline uint32_t millis() { return g_mock_millis += MOCK_MILLIS_TICK; }
#else
inline uint32_t millis() { return g_mock_millis; }
#endif
inline uint32_t micros() { return millis() * 1000u; }
inline void delay(uint32_t ms) { g_mock_millis += ms; }
inline void delayMicroseconds(uint32_t us) { g_mock_millis += (us + 999) / 1000; }
inline void randomSeed(unsigned long seed) { std::srand((unsigned) seed); }
template<typename T, typename U> inline auto min(T a, U b) { return a < b ? a : b; }
template<typename T, typename U> inline auto max(T a, U b) { return a > b ? a : b; }
template<typename T, typename L, typename H> inline T constrain(T x, L lo, H hi) { return x < lo ? lo : (x > hi ? hi : x); }
inline char* ltoa(long v, char* buf, int base) {
  if (base == 16) sprintf(buf, "%lx", v); else sprintf(buf, "%ld", v);
  return buf;
}
inline long random(long lo, long hi) { return lo + (std::rand() % (hi - lo)); }

class MockSerial : public Stream {
public:
  size_t write(uint8_t) override { return 1; }
  void println(const char* = "") { }
  void begin(unsigned long) { }
};
inline MockSerial Serial;
