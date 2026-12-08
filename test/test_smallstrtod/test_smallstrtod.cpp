// small_strtod (SmallStrtod.cpp) against the host C library's correctly rounding strtod.
#include <gtest/gtest.h>
#include <helpers/SmallStrtod.h>
#include <float.h>
#include <math.h>
#include <random>
#include <stdio.h>
#include <stdlib.h>
#include <string>

static void same(const char* s) {
  char* e1; char* e2;
  double a = small_strtod(s, &e1), b = strtod(s, &e2);
  EXPECT_EQ(a, b) << s;
  EXPECT_EQ(e1 - s, e2 - s) << s;
}

TEST(SmallStrtod, EverydayNumbers) {
  const char* t[] = { "0", "1", "-1", "+1", "910.525", "  869.618", "62.5", "250", "7.8125", "0.0005",
                      "-0.0", "00012.5000", "1e3", "1E-3", "2.5e+2", ".5", "5.", "123456789012345",
                      "0.1", "0.2", "0.3", "3.14159265358979", "907.5 125", "12abc", "1e", "1e+", "-.5e-2",
                      "433.92", "2400.0", "915.000001" };
  for (auto s : t) same(s);
}

TEST(SmallStrtod, NotNumbers) {
  const char* t[] = { "", " ", "-", ".", "+.", "abc", "nan", "inf", "-inf", "e5" };
  for (auto s : t) {
    char* e;
    EXPECT_EQ(0.0, small_strtod(s, &e)) << s;
    EXPECT_EQ(s, e) << s;   // nothing read
  }
  char* e;
  EXPECT_EQ(0.0, small_strtod("0x1p3", &e));   // hex floats aren't read: just the 0
  const char* h = "0x1p3";
  EXPECT_EQ(1.0 * 0, small_strtod(h, &e));
  EXPECT_EQ(h + 1, e);
}

TEST(SmallStrtod, TooBigOrSmall) {
  EXPECT_EQ(DBL_MAX, small_strtod("1e400", nullptr));
  EXPECT_EQ(-DBL_MAX, small_strtod("-9e999999", nullptr));
  EXPECT_EQ(DBL_MAX, small_strtod("2e308", nullptr));
  EXPECT_EQ(0.0, small_strtod("1e-400", nullptr));
}

// Random decimals with up to 15 significant digits and the point moved up to 22 places: exact.
TEST(SmallStrtod, RandomExact) {
  std::mt19937_64 rng(42);
  char buf[64];
  for (int i = 0; i < 200000; i++) {
    int nd = 1 + (int) (rng() % 15);
    std::string d;
    for (int k = 0; k < nd; k++) d += (char) ('0' + (k == 0 ? 1 + rng() % 9 : rng() % 10));
    int point = (int) (rng() % (nd + 1));
    std::string s = d.substr(0, point) + "." + d.substr(point);
    int frac = nd - point;   // the value is d * 10^(e - frac): keep that within 22 places
    int e = (int) (rng() % 45) - 22 + frac;
    if (e - frac < -22 || e - frac > 22) continue;
    snprintf(buf, sizeof(buf), "%s%se%d", rng() & 1 ? "-" : "", s.c_str(), e);
    same(buf);
  }
}

// Anything else in range: within a few units in the last place.
TEST(SmallStrtod, RandomClose) {
  std::mt19937_64 rng(7);
  char buf[64];
  for (int i = 0; i < 200000; i++) {
    snprintf(buf, sizeof(buf), "%.*e", 1 + (int) (rng() % 25), ldexp((double) (rng() >> 11), (int) (rng() % 1800) - 1000));
    double a = small_strtod(buf, nullptr), b = strtod(buf, nullptr);
    if (b >= 1e308 || b == 0 || fabs(b) < 1e-300) continue;
    EXPECT_LE(fabs(a - b) / fabs(b), 1e-14) << buf;
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
