#include <gtest/gtest.h>
#include <helpers/ClockCal.h>
#include <Arduino.h>
static inline void randomSeed(long) { }                   // Arduino's, for the RNG class in ArduinoHelpers.h
static inline long random(long lo, long hi) { return lo + (hi - lo) / 2; }
#include <helpers/ArduinoHelpers.h>
#include <helpers/TickMillis.h>
#include <helpers/MillisDeadline.h>
#include <math.h>
#include <stdlib.h>

using namespace clockcal;

TEST(RateTrim, AddsTheRateOverADayExactly) {
  RateTrim t;
  t.ppb = 13000;   // the clock runs 13 ppm slow: add 13 ppm
  int64_t ms = 0;
  for (int i = 0; i < 8640000; i++) ms += t.advance(10);   // a day in 10 ms steps
  EXPECT_EQ(1123, ms);                                      // 86400 s * 13e-6 = 1.1232 s
  EXPECT_EQ(1123200000000LL, t.total_ps);
  t = RateTrim();
  t.ppb = -250;
  ms = 0;
  for (int i = 0; i < 864; i++) ms += t.advance(100000);   // a day in 100 s steps
  EXPECT_EQ(-21, ms);                                       // -21.6 ms: whole ms so far, the rest carried
  EXPECT_EQ(-600000000LL, t.frac_ps);
}

// readings every 30 s of a device clock running at (1 + dev_ppb) against the radio crystal
static void feed(Flywheel& f, int n, double dev_ppb, uint32_t& ticks, double& radio) {
  for (int i = 0; i < n; i++) {
    ticks += 30720;                                       // 30 s of 1024 Hz ticks
    radio += 30720.0 * 31250.0 / (1.0 + dev_ppb * 1e-9);  // a slow device tick lasts longer
    f.add(ticks & 0xFFFFFF, (uint32_t)(uint64_t)llround(fmod(radio, 4294967296.0)));
  }
}

TEST(Flywheel, MeasuresTheDeviceClockAcrossWraps) {
  Flywheel f;
  uint32_t ticks = 0xFFF000;   // the 24-bit tick count wraps in the first pair
  double radio = 4294000000.0; // and the 32-bit radio count
  feed(f, 1, -13000, ticks, radio);
  EXPECT_FALSE(f.valid());
  feed(f, 30, -13000, ticks, radio);
  ASSERT_TRUE(f.valid());
  EXPECT_NEAR(-13000, f.ppb(), 2);
  EXPECT_EQ(0u, f.breaks());
  EXPECT_EQ((uint32_t)Flywheel::PAIRS, f.pairs());
}

TEST(Flywheel, ARestartedCountStartsANewSegment) {
  Flywheel f;
  uint32_t ticks = 1000;
  double radio = 0;
  feed(f, 10, 5000, ticks, radio);
  ASSERT_TRUE(f.valid());
  int64_t before = f.radioNow();
  // the radio was reset: its count starts again near 0
  ticks += 30720;
  EXPECT_FALSE(f.add(ticks, 12345));
  EXPECT_EQ(1u, f.breaks());
  EXPECT_EQ(1u, f.segment());
  EXPECT_FALSE(f.valid());
  radio = 12345;
  feed(f, 6, 5000, ticks, radio);
  EXPECT_TRUE(f.valid());
  EXPECT_NEAR(5000, f.ppb(), 2);
  EXPECT_NE(before, f.radioNow());
}

TEST(Flywheel, AnchorAfterARestartIsNotABreak) {
  Flywheel f;
  uint32_t ticks = 0;
  double radio = 0;
  feed(f, 5, 0, ticks, radio);
  ticks += 30720;
  EXPECT_FALSE(f.add(ticks, 77));   // broke
  f.anchor(ticks + 1, 500);         // the count set again: a new base
  radio = 500;
  ticks += 1;
  feed(f, 5, 1000, ticks, radio);
  EXPECT_EQ(1u, f.breaks());
  EXPECT_TRUE(f.valid());
  EXPECT_NEAR(1000, f.ppb(), 2);
}

TEST(Flywheel, ReadingsTooFarApartBreak) {
  Flywheel f;
  uint32_t ticks = 0;
  double radio = 0;
  feed(f, 5, 0, ticks, radio);
  ticks += 1024 * 200;   // 200 s: the radio count wrapped at least once in between, unknown how often
  radio += 1024.0 * 200 * 31250;
  EXPECT_FALSE(f.add(ticks, (uint32_t)(uint64_t)fmod(radio, 4294967296.0)));
  EXPECT_EQ(1u, f.breaks());
}

TEST(Flywheel, UnwrapsALaterRead) {
  Flywheel f;
  uint32_t ticks = 0;
  double radio = 4290000000.0;
  feed(f, 5, 0, ticks, radio);
  int64_t now = f.radioNow();
  uint32_t later = (uint32_t)(f.radioNow() + 10000000);   // 0.3 s on, past the 32-bit wrap
  EXPECT_EQ(now + 10000000, f.unwrap(later));
}

static const uint8_t A[2] = { 0x07, 0x22 }, B[2] = { 0x47, 0x80 }, C[2] = { 0x88, 0x88 }, D[3] = { 0xe3, 0xe5, 0x15 };

TEST(MeshMedian, MedianOfRadiosNotPackets) {
  MeshMedian m;
  // A sends 100 packets at -300 Hz, B and C a few at +100 and +150: the median radio is +100
  for (int i = 0; i < 100; i++) m.add(A, 2, -300, 1000 + i);
  for (int i = 0; i < 5; i++) { m.add(B, 2, 100, 2000 + i); m.add(C, 2, 150, 2000 + i); }
  int32_t ppb = 0;
  ASSERT_EQ(3, m.median(3000, 3600000, 910.525f, &ppb));
  EXPECT_NEAR(-109.8, ppb, 1);   // they are 100 Hz above us: our crystal is slow
}

TEST(MeshMedian, OneByteIdsAndStaleOrFewReadingsDontCount) {
  MeshMedian m;
  uint8_t one = 0x07;
  for (int i = 0; i < 10; i++) m.add(&one, 1, 500, 1000);
  EXPECT_EQ(0, m.used());
  for (int i = 0; i < 10; i++) m.add(A, 2, 50, 1000);
  for (int i = 0; i < 3; i++) m.add(B, 2, 50, 1000);   // under MIN_READINGS
  for (int i = 0; i < 10; i++) m.add(D, 3, -50, 1000); // keyed by its first 2 bytes
  int32_t ppb = 0;
  EXPECT_EQ(2, m.median(2000, 3600000, 910.525f, &ppb));
  EXPECT_NEAR(0, ppb, 1);
  EXPECT_EQ(0, m.median(1000 + 3600001, 3600000, 910.525f, &ppb));   // all stale
}

TEST(MeshMedian, FollowsDriftAndReplacesTheLeastRecent) {
  MeshMedian m;
  for (int i = 0; i < 20; i++) m.add(A, 2, 100, i);
  for (int i = 0; i < 40; i++) m.add(A, 2, 200, 100 + i);   // the radio warmed up
  EXPECT_NEAR(200 * 16, m.rows[0].mean_x16, 16);
  // fill the table; the next new radio takes the row heard least lately (A's)
  uint8_t id[2] = { 0x10, 0 };
  for (int k = 1; k < MeshMedian::ROWS; k++) { id[1] = k; m.add(id, 2, 0, 1000 + k); }
  EXPECT_EQ(MeshMedian::ROWS, m.used());
  id[1] = 0xEE;
  m.add(id, 2, 0, 5000);
  for (int i = 0; i < MeshMedian::ROWS; i++) EXPECT_FALSE(m.rows[i].id[0] == 0x07 && m.rows[i].id[1] == 0x22);
}

// catches of frames on a radio crystal running at (1 + ppb): frame k's sync at k * PERIOD * (1 + ppb)
static int64_t frameAt(int64_t k, double ppb, double t0 = 1e9) {
  return (int64_t)llround(t0 + k * FlexFit::PERIOD * (1.0 + ppb * 1e-9));
}

TEST(FlexFit, OneCatchEvery20MinutesGivesTheRadioCrystal) {
  FlexFit f;
  srand(1);
  int64_t k = 0;
  for (int i = 0; i < 13; i++) {   // 4 hours
    int64_t noise = (rand() % 6401) - 3200;   // +-100 us
    ASSERT_TRUE(f.add(frameAt(k, 170) + noise, 0, i * 1200000u));
    k += 640 + (rand() % 3);   // ~20 min, whichever frame the window caught
  }
  int32_t ppb = 0;
  ASSERT_TRUE(f.ppb(&ppb));
  EXPECT_NEAR(170, ppb, 15);
}

TEST(FlexFit, RejectsOffGridAndNeedsSpan) {
  FlexFit f;
  EXPECT_TRUE(f.add(frameAt(0, 0), 0, 0));
  EXPECT_FALSE(f.add(frameAt(10, 0) + 30000000, 0, 1000));   // half a frame off: not a frame sync
  EXPECT_TRUE(f.add(frameAt(10, 0) + 1000, 0, 1000));
  EXPECT_TRUE(f.add(frameAt(20, 0), 0, 2000));
  int32_t ppb;
  EXPECT_FALSE(f.ppb(&ppb));   // 37 s is not an hour
  // a false catch kept first refuses the real ones, but only 3 times
  FlexFit g;
  EXPECT_TRUE(g.add(frameAt(0, 0) + 25000000, 0, 0));
  EXPECT_FALSE(g.add(frameAt(5, 0), 0, 1));
  EXPECT_FALSE(g.add(frameAt(9, 0), 0, 2));
  EXPECT_TRUE(g.add(frameAt(14, 0), 0, 3));
  EXPECT_EQ(1, g.count());
  EXPECT_TRUE(g.add(frameAt(20, 0), 0, 4));
  // a new flywheel segment: the old catches are on another time base
  EXPECT_TRUE(f.add(5, 1, 3000));
  EXPECT_EQ(1, f.count());
}

TEST(FlexFit, PredictsTheNextFrame) {
  FlexFit f;
  f.add(frameAt(0, 2000), 0, 0);
  f.add(frameAt(1920, 2000), 0, 3600000);   // an hour later
  int64_t at = 0;
  ASSERT_EQ(2, f.count());
  ASSERT_TRUE(f.next(frameAt(1920, 2000) + 9 * 32000000LL, &at));   // 9 s after the last catch
  EXPECT_NEAR((double)frameAt(1925, 2000), (double)at, 2);
}

TEST(FlexFit, ExpiresOldCatches) {
  FlexFit f;
  for (int i = 0; i < 5; i++) f.add(frameAt(i * 640, 0), 0, i * 1200000u);
  f.expire(4 * 1200000u, 2 * 1200000u);   // keeps those up to 40 min old
  EXPECT_EQ(3, f.count());
}

TEST(FlexFit, AimsAtTheFramesThatCarryTraffic) {
  FlexFit f;
  f.add(frameAt(14, 0), 0, 0);   // frame 14 of the minute is frame 0 of the phases
  EXPECT_EQ(0, f.phaseOf(frameAt(14, 0)));
  EXPECT_EQ(2, f.phaseOf(frameAt(16 + 32 * 5, 0)));
  f.score(0, true);
  for (int i = 0; i < 3; i++) { f.score(1, true); f.score(5, false); }
  int64_t at = 0;
  int ph = -1;
  // from just after frame 14 + 64: frame 1 (3/3) beats the untried ones (1/2) and frame 0 (1/1)
  ASSERT_TRUE(f.nextBest(frameAt(14 + 64, 0) + 1000, &at, &ph));
  EXPECT_EQ(1, ph);
  EXPECT_NEAR((double)frameAt(15 + 64, 0), (double)at, 2);
  // three in a row: 0, 1, 2 (1/1, 3/3, untried) beat 1, 2, 3
  ASSERT_TRUE(f.nextBest(frameAt(14 + 64, 0) - 100000, &at, &ph, 3));
  EXPECT_EQ(0, ph);
  // a new segment starts the scores over
  f.add(5, 1, 1000);
  EXPECT_EQ(0, f.tries(1));
}

TEST(SlowOffset, StartsAtTheFirstValueThenSlews) {
  SlowOffset s;
  s.update(160, SRC_MESH);
  EXPECT_EQ(160, s.value());
  for (int i = 0; i < 60; i++) s.update(-40, SRC_FLEX);   // an hour of FLEX: most of the way there
  EXPECT_EQ(SRC_FLEX, s.source());
  EXPECT_LT(s.value(), 40);
  EXPECT_GT(s.value(), -40);
  for (int i = 0; i < 600; i++) s.update(-40, SRC_FLEX);
  EXPECT_NEAR(-40, s.value(), 2);
}

// frames caught on 929.9375 MHz, 1 Dec 2026 (the 4 bytes after b068a6c6)
TEST(FlexTime, ReadsCycleAndFrame) {
  uint8_t c = 0, f = 0;
  const uint8_t a[4] = { 0x46, 0x2c, 0x06, 0x0a }, b[4] = { 0x86, 0xac, 0x05, 0x6e };
  ASSERT_TRUE(flexFrameInfo(a, &c, &f));
  EXPECT_EQ(6, c);
  EXPECT_EQ(52, f);
  ASSERT_TRUE(flexFrameInfo(b, &c, &f));
  EXPECT_EQ(6, c);
  EXPECT_EQ(53, f);
}

TEST(FlexTime, RefusesAnyBitError) {
  uint8_t c, f;
  for (int i = 0; i < 31; i++) {
    uint8_t a[4] = { 0x46, 0x2c, 0x06, 0x0a };
    a[i >> 3] ^= 0x80 >> (i & 7);
    EXPECT_FALSE(flexFrameInfo(a, &c, &f)) << i;
  }
  const uint8_t junk[4] = { 0x07, 0xf4, 0x02, 0x01 };   // a damaged word from the first night
  EXPECT_FALSE(flexFrameInfo(junk, &c, &f));
}

TEST(FlexTime, ClockAheadOfTheFrameNumber) {
  // cycle 6 frame 52 starts 1537.5 s into the network's hour; the stamp comes 50.66 ms later. The network
  // runs 18 s ahead of UTC, so a right clock reads xx:25:19.55066 at the stamp (unix 1796185519 is xx:25:19)
  const int64_t right = 1796185519550660LL;
  EXPECT_EQ(0, flexClockAhead(right, 6, 52, 18));
  EXPECT_EQ(2000000, flexClockAhead(right + 2000000, 6, 52, 18));
  EXPECT_EQ(-1200000000LL, flexClockAhead(right - 1200000000LL, 6, 52, 18));
  EXPECT_EQ(-18000000, flexClockAhead(right, 6, 52, 0));           // were the network on UTC, this clock would be 18 s behind
  // the number says nothing of the hour: 40 minutes ahead reads as 20 behind
  EXPECT_EQ(-1200000000LL, flexClockAhead(right + 2400000000LL, 6, 52, 18));
  EXPECT_EQ(0, flexClockAhead(right + 1875000, 6, 53, 18));
  EXPECT_EQ(0, flexClockAhead(right - 1537500000LL + 3600000000LL, 0, 0, 18));   // the next hour's first frame
}

static void hexBytes(const char* h, uint8_t* out) {
  for (int i = 0; h[i] && h[i + 1]; i += 2) { char b[3] = { h[i], h[i + 1], 0 }; out[i / 2] = (uint8_t)strtoul(b, NULL, 16); }
}

// 929.9375 MHz, 1 Dec 2026 21:35:42 MST (04:35:42 UTC on the 2nd): frame 0 of cycle 9, the 48 bytes after the sync
static const char* FRAME_2136 = "b068a6c66900000faaae85551f37806b165a24133888b50fb5c1083f1595340644461bf47b9781a9d6d0a359899bc1a0";
// 21:47:42 (cycle 12), with bit errors in 5 of the 8 words; 23:11:42 (cycle 3)
static const char* FRAME_2148 = "b068a6c6c300063aaaae8555171d0246bd502f1a3802b70f34c888171015350545459a57763bae883bd602742c624885";
static const char* FRAME_2312 = "b068a6c63c000314aaae85551690a9683d522d1238a8bc0ebdc100363414160444443662d79f0c247e142a02adb9e2c3";
// the frame after the first: no time words
static const char* FRAME_PLAIN = "b068a6c6a980036baaae855517aa824a3a562a165e4e32e2a202426e3e2a2222222252b256be02ca2e8a9a5eca800001";

TEST(FlexTime, ReadsDateTimeAndZoneWords) {
  uint8_t d[48];
  FlexTimeWords w;
  uint8_t c, f;
  hexBytes(FRAME_2136, d);
  ASSERT_TRUE(flexFrameInfo(&d[4], &c, &f));
  EXPECT_EQ(9, c);
  EXPECT_EQ(0, f);
  ASSERT_TRUE(flexTimeWords(d, &w));
  EXPECT_TRUE(w.have_date && w.have_time && w.have_zone);
  EXPECT_EQ(12, w.month);
  EXPECT_EQ(1, w.day);
  EXPECT_EQ(0, w.year);
  EXPECT_EQ(21, w.hour);
  EXPECT_EQ(36, w.minute);       // 4 minutes a cycle: cycle 9 starts at :36 on the network's clock
  EXPECT_EQ(0, w.sec8);
  EXPECT_EQ(0x19, w.zone);       // GMT-7
  EXPECT_TRUE(w.standard);
  int64_t us = 0;
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1796186142000000LL, us);   // 2 Dec 2026 04:35:42 UTC: the host logged the frame at ...142.393
  hexBytes(FRAME_2312, d);
  ASSERT_TRUE(flexTimeWords(d, &w));
  EXPECT_EQ(2, w.fixed);
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1796191902000000LL, us);   // logged at ...902.929
  hexBytes(FRAME_PLAIN, d);
  EXPECT_FALSE(flexTimeWords(d, &w));
}

TEST(FlexTime, CorrectsUpToTwoBitsAndSaysSo) {
  uint8_t d[48];
  FlexTimeWords w;
  int64_t us;
  hexBytes(FRAME_2136, d);
  ASSERT_TRUE(flexTimeWords(d, &w));
  EXPECT_EQ(0, w.fixed);
  d[20] ^= 0x10;                 // one bit in block 0
  ASSERT_TRUE(flexTimeWords(d, &w));
  EXPECT_EQ(1, w.fixed);
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1796186142000000LL, us);
  hexBytes(FRAME_2148, d);       // as caught: 2 bits wrong in three of its words
  ASSERT_TRUE(flexTimeWords(d, &w));
  EXPECT_EQ(2, w.fixed);
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1796186862000000LL, us);   // 04:47:42 UTC, logged at ...862.864
}

TEST(FlexTime, ZonesDatesAndDaylightSaving) {
  int32_t e;
  ASSERT_TRUE(flexZoneSeconds(0x19, &e)); EXPECT_EQ(-7 * 3600, e);
  ASSERT_TRUE(flexZoneSeconds(0x00, &e)); EXPECT_EQ(0, e);
  ASSERT_TRUE(flexZoneSeconds(0x0C, &e)); EXPECT_EQ(12 * 3600, e);
  ASSERT_TRUE(flexZoneSeconds(0x0F, &e)); EXPECT_EQ(5 * 3600 + 1800, e);
  ASSERT_TRUE(flexZoneSeconds(0x11, &e)); EXPECT_EQ(5 * 3600 + 2700, e);
  ASSERT_TRUE(flexZoneSeconds(0x14, &e)); EXPECT_EQ(-(3 * 3600 + 1800), e);
  ASSERT_TRUE(flexZoneSeconds(0x1F, &e)); EXPECT_EQ(-3600, e);
  EXPECT_FALSE(flexZoneSeconds(0x10, &e));
  FlexTimeWords w;
  memset(&w, 0, sizeof(w));
  w.have_date = w.have_time = w.have_zone = true;
  // 31 Dec 2026 17:00:00 local standard time, GMT-7, on a network 18 s ahead: 23:59:42 UTC that day
  w.month = 12; w.day = 31; w.year = 0; w.hour = 17; w.minute = 0; w.zone = 0x19; w.standard = true;
  int64_t us;
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1798761582000000LL, us);
  // 17:04 is past midnight UTC: 1 Jan 2027 00:03:42
  w.minute = 4;
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1798761822000000LL, us);
  // 1 Jul 2027 18:00 daylight saving time in the same zone = 17:00 standard = 00:00 UTC on the 2nd, less 18 s
  w.month = 7; w.day = 1; w.year = 1; w.hour = 18; w.minute = 0; w.standard = false;
  ASSERT_TRUE(flexWordsUnix(w, 18, &us));
  EXPECT_EQ(1814486382000000LL, us);
  w.zone = 0x10;
  EXPECT_FALSE(flexWordsUnix(w, 18, &us));
  w.zone = 0x19; w.month = 13;
  EXPECT_FALSE(flexWordsUnix(w, 18, &us));
}

TEST(FlexTime, MovesByWhatIsKnownOfTheClock) {
  bool no;
  const int64_t S = 1000000LL, MIN = 60 * S;
  // never set: the number can't say
  EXPECT_EQ(0, flexFrameMove(TIME_UNSET, -3 * S, &no)); EXPECT_TRUE(no);
  // carried through a reset: forward only, up to an hour
  EXPECT_EQ(3 * S, flexFrameMove(TIME_FLOOR, -3 * S, &no)); EXPECT_FALSE(no);
  EXPECT_EQ(20 * MIN, flexFrameMove(TIME_FLOOR, -20 * MIN, &no));
  EXPECT_EQ(40 * MIN, flexFrameMove(TIME_FLOOR, 20 * MIN, &no));    // reads 20 minutes fast: it is 40 slow
  EXPECT_EQ(-2 * S, flexFrameMove(TIME_FLOOR, 2 * S, &no));         // unless only just fast
  // set: the nearest fit, either way, but not near half an hour
  EXPECT_EQ(-20 * MIN, flexFrameMove(TIME_SET, 20 * MIN, &no)); EXPECT_FALSE(no);
  EXPECT_EQ(20 * MIN, flexFrameMove(TIME_SET, -20 * MIN, &no));
  EXPECT_EQ(0, flexFrameMove(TIME_SET, 28 * MIN, &no)); EXPECT_TRUE(no);
}

TEST(TimeKeep, GoodOnlyAsWritten) {
  TimeKeep k;
  memset(&k, 0xA5, sizeof(k));
  EXPECT_FALSE(k.good());
  k.put(1796224000, TIME_SET);
  EXPECT_TRUE(k.good());
  k.unix_s++;
  EXPECT_FALSE(k.good());
  k.put(1796224000, TIME_UNSET);
  EXPECT_FALSE(k.good());
  k.put(1796224000, TIME_FLOOR);
  k.clear();
  EXPECT_FALSE(k.good());
}

// ---- the clock kept through a reset (a new clock object stands in for the restart) ----
static const uint32_t T_SET = 1796224000;
static void tickFor(VolatileRTCClock& c, uint32_t ms) {
  for (uint32_t t = 0; t < ms; t += 100) { g_mock_millis += 100; c.tick(); }
}

TEST(ClockKeep, AResetKeepsTheTime) {
  timeKeep().clear();
  { VolatileRTCClock c(true);
    EXPECT_LT(c.getCurrentTime(), TIME_MIN_SANE);       // never set: May 2024
    c.setCurrentTime(T_SET);
    tickFor(c, 90000); }
  VolatileRTCClock after(true);
  EXPECT_EQ(T_SET + 90, after.getCurrentTime());
  tickFor(after, 5000);
  EXPECT_EQ(T_SET + 95, after.getCurrentTime());
}

TEST(ClockKeep, AClockNeverSetIsNotKept) {
  timeKeep().clear();
  { VolatileRTCClock c(true); tickFor(c, 90000); }
  EXPECT_FALSE(timeKeep().good());
  VolatileRTCClock after(true);
  EXPECT_LT(after.getCurrentTime(), TIME_MIN_SANE);
}

// clkreboot sets the clock to May 2024 and restarts: the copy has to go too, or it would come straight back
TEST(ClockKeep, SettingItToNothingForgetsIt) {
  timeKeep().clear();
  { VolatileRTCClock c(true);
    c.setCurrentTime(T_SET + 86400 * 400);              // a wrong time, a year ahead
    tickFor(c, 5000);
    c.setCurrentTime(1715770351); }                     // what clkreboot does
  EXPECT_FALSE(timeKeep().good());
  VolatileRTCClock after(true);
  EXPECT_EQ(1715770351u, after.getCurrentTime());
}

TEST(ClockKeep, ADamagedCopyIsNotUsed) {
  timeKeep().clear();
  { VolatileRTCClock c(true); c.setCurrentTime(T_SET); tickFor(c, 1000); }
  timeKeep().unix_s += 3600;                            // RAM changed under it (a power dip)
  VolatileRTCClock after(true);
  EXPECT_LT(after.getCurrentTime(), TIME_MIN_SANE);
}

TEST(ClockKeep, OffLeavesTheCopyAlone) {
  timeKeep().clear();
  { VolatileRTCClock c(false); c.setCurrentTime(T_SET); tickFor(c, 1000); }
  EXPECT_FALSE(timeKeep().good());
  timeKeep().put(T_SET, TIME_FLOOR);
  VolatileRTCClock after(false);
  EXPECT_LT(after.getCurrentTime(), TIME_MIN_SANE);
  timeKeep().clear();
}

// the clock moved by adjustMs: forward at once, back by standing still, never reading earlier
TEST(ClockAdjust, ForwardAtOnceBackByStandingStill) {
  VolatileRTCClock c;
  c.setCurrentTime(1796224000);
  int64_t ms = 0;
  g_mock_millis += 250;
  ASSERT_TRUE(c.getTimeMs(&ms));
  EXPECT_EQ(1796224000250LL, ms);
  ASSERT_TRUE(c.adjustMs(4971));
  c.getTimeMs(&ms);
  EXPECT_EQ(1796224005221LL, ms);
  EXPECT_EQ(1796224005u, c.getCurrentTime());

  ASSERT_TRUE(c.adjustMs(-3215));          // 3.215 s fast: the target drops at once, the clock itself waits
  c.getTimeMs(&ms);
  EXPECT_EQ(1796224002006LL, ms);
  uint32_t last = c.getCurrentTime();
  EXPECT_EQ(1796224005u, last);
  for (int i = 0; i < 60; i++) {           // 6 s in 100 ms steps
    g_mock_millis += 100;
    c.tick();
    EXPECT_GE(c.getCurrentTime(), last);
    last = c.getCurrentTime();
    c.getTimeMs(&ms);
    EXPECT_EQ(1796224002006LL + (i + 1) * 100, ms);
  }
  EXPECT_EQ(1796224008u, c.getCurrentTime());   // 6 s on from the target: the hold is over

  c.adjustMs(-1000);                       // a move forward takes off what is left of a hold
  c.adjustMs(400);
  g_mock_millis += 600;
  c.getTimeMs(&ms);
  EXPECT_EQ(1796224008006LL, ms);
  EXPECT_EQ(1796224008u, c.getCurrentTime());
}

static uint32_t g_set_seen = 0;
TEST(ClockAdjust, StepsEitherWayAndTellsWhoListensWhenSet) {
  VolatileRTCClock c;
  onClockSet = [](uint32_t t) { g_set_seen = t; };
  c.setCurrentTime(1796224000);
  EXPECT_EQ(1796224000u, g_set_seen);
  g_set_seen = 0;
  int64_t ms = 0;
  ASSERT_TRUE(c.stepMs(-1500250));           // 25 minutes fast: back at once
  c.getTimeMs(&ms);
  EXPECT_EQ(1796222499750LL, ms);
  EXPECT_EQ(1796222499u, c.getCurrentTime());
  ASSERT_TRUE(c.stepMs(81456049000LL));      // a clock at nothing set years on (more than 32 bits of ms)
  c.getTimeMs(&ms);
  EXPECT_EQ(1877678548750LL, ms);
  c.adjustMs(-2000);
  ASSERT_TRUE(c.stepMs(1000));               // a step ends a hold
  g_mock_millis += 500;
  c.getTimeMs(&ms);
  EXPECT_EQ(1877678548250LL, ms);
  EXPECT_EQ(0u, g_set_seen);                 // moves by the clock correction are not "sets"
  onClockSet = 0;
}

// ---- millis() from a 1024-a-second tick count (nRF52): through the tick count's wrap at 48.5 days ----

// millis() as the nRF52 build computes it, for a tick count that has run 'ticks' in all
struct TickClock {
  uint32_t state = 0;
  uint32_t at(uint64_t ticks) {
    uint32_t next;
    uint64_t t = tickmillis::extend(state, (uint32_t)ticks, next);
    state = next;
    return tickmillis::toMillis(t, 1024);
  }
  static uint32_t core(uint64_t ticks) { return (uint32_t)(((uint64_t)(uint32_t)ticks * 1000) / 1024); }   // the Adafruit core's sum
};

TEST(TickMillis, RunsThroughTheTickWrapWithoutAStep) {
  const uint64_t WRAP = 1ull << 32;
  // the fault being fixed: across the wrap the core's value steps by 28 hours
  EXPECT_EQ(100663296u + 1000u, (uint32_t)(TickClock::core(WRAP + 512) - TickClock::core(WRAP - 512)));   // 1 s apart

  TickClock c;
  uint64_t t = 0;
  uint32_t prev = c.at(0);
  uint64_t step = 1024ull * 3600 * 24 * 5 + 333;   // 5 days and a bit: a look at least every half range (24 days)
  for (int i = 0; i < 400; i++) {                  // 5.5 years, 41 tick wraps and 40 wraps of millis() itself
    uint64_t nt = t + step;
    uint32_t now = c.at(nt);
    uint64_t want = nt * 1000 / 1024 - t * 1000 / 1024;
    ASSERT_EQ((uint32_t)want, (uint32_t)(now - prev)) << "at tick " << nt;
    ASSERT_EQ((uint32_t)(nt * 1000 / 1024), now);
    t = nt; prev = now;
  }
  // and close around one wrap, a tick at a time
  TickClock d;
  d.at(WRAP / 2 + 5);
  prev = d.at(WRAP - 3000);
  for (uint64_t k = WRAP - 2999; k < WRAP + 3000; k++) {
    uint32_t now = d.at(k);
    ASSERT_LE((uint32_t)(now - prev), 1u) << "at tick " << k;
    prev = now;
  }
}

// Callers that interrupt each other: each works from the state it read before its tick, and only the
// first to store wins. Whatever the order, every answer is right and the state never counts a wrap twice.
TEST(TickMillis, InterleavedCallersAgree) {
  const uint64_t WRAP = 1ull << 32;
  uint32_t state = 0, tmp;
  tickmillis::extend(state, (uint32_t)(WRAP - 1000), tmp);
  state = tmp;                                    // wraps 0, upper half
  uint32_t seenA = state, seenB = state;          // both read the state before the wrap

  uint32_t nextB;                                 // B reads its tick after the wrap and stores first
  uint64_t b = tickmillis::extend(seenB, (uint32_t)(WRAP + 10), nextB);
  EXPECT_EQ(WRAP + 10, b);
  state = nextB;

  uint32_t nextA;                                 // A had read its tick before the wrap
  uint64_t a = tickmillis::extend(seenA, (uint32_t)(WRAP - 5), nextA);
  EXPECT_EQ(WRAP - 5, a);
  EXPECT_EQ(seenA, nextA);                        // nothing to store
  uint32_t nextA2;                                // or after it: same answer as B's, and its store loses (state != seenA)
  EXPECT_EQ(WRAP + 12, tickmillis::extend(seenA, (uint32_t)(WRAP + 12), nextA2));
  EXPECT_NE(seenA, state);
  EXPECT_EQ(nextB, nextA2);

  uint32_t nextC;                                 // a later caller, from the stored state: one wrap, not two
  EXPECT_EQ(WRAP + 500, tickmillis::extend(state, (uint32_t)(WRAP + 500), nextC));
  EXPECT_EQ(state, nextC);
  EXPECT_EQ(2 * WRAP + 7, tickmillis::extend((2u << 1) | 0u, 7, nextC));   // wraps counted carry on
}

// The clock itself across the wrap: it used to gain 27.96 hours
TEST(TickMillis, ClockKeepsTimeAcrossTheTickWrap) {
  const uint64_t WRAP = 1ull << 32;
  TickClock m;
  uint64_t t = WRAP - 1024ull * 3600;             // an hour before the wrap
  m.at(WRAP / 2 + 1);
  g_mock_millis = m.at(t);
  VolatileRTCClock c;
  c.setCurrentTime(1796224000);
  for (int i = 0; i < 2 * 3600; i++) {            // two hours, a second at a time
    t += 1024;
    g_mock_millis = m.at(t);
    c.tick();
  }
  EXPECT_EQ(1796224000u + 7200u, c.getCurrentTime());

  g_mock_millis = TickClock::core(WRAP - 1024ull * 3600);   // the same two hours on the core's millis()
  VolatileRTCClock old;
  old.setCurrentTime(1796224000);
  t = WRAP - 1024ull * 3600;
  for (int i = 0; i < 2 * 3600; i++) {
    t += 1024;
    g_mock_millis = TickClock::core(t);
    old.tick();
  }
  EXPECT_EQ(1796224000u + 7200u + 100663u, old.getCurrentTime());   // 27.96 hours ahead
}

// ---- deadlines on the millis() clock: right through its wrap at 49.7 days ----

TEST(MillisDeadline, PendingUntilReachedThenDue) {
  g_mock_millis = 500000;
  uint32_t at = g_mock_millis + 15000;
  EXPECT_TRUE(millisPending(at));
  EXPECT_FALSE(millisDue(at));
  g_mock_millis += 14999;
  EXPECT_TRUE(millisPending(at));
  g_mock_millis += 1;                 // reached: as `now >= deadline`
  EXPECT_TRUE(millisDue(at));
  g_mock_millis += 1;
  EXPECT_TRUE(millisDue(at));
  EXPECT_TRUE(millisDue(g_mock_millis));       // "do it now"
  EXPECT_TRUE(millisDue(0));                   // never set
  EXPECT_FALSE(millisPending(0));
}

TEST(MillisDeadline, WorksAcrossTheWrap) {
  g_mock_millis = 0xFFFFFFFFu - 4000;          // 4 s before millis() wraps
  uint32_t at = g_mock_millis + 15000;         // a small number after the wrap
  ASSERT_LT(at, 20000u);
  EXPECT_TRUE(millisPending(at));              // the plain `now >= deadline` said due here
  g_mock_millis += 5000;                       // wrapped
  EXPECT_TRUE(millisPending(at));
  g_mock_millis += 10000;
  EXPECT_TRUE(millisDue(at));

  // a deadline set before the wrap and reached before it, looked at after: still due.
  // The plain comparison said "not yet" for the next 49 days.
  g_mock_millis = 0xFFFFFFFFu - 60000;
  uint32_t old = g_mock_millis + 1000;
  g_mock_millis += 120000;                     // wrapped
  EXPECT_TRUE(millisDue(old));
  EXPECT_FALSE(millisPending(old));
}

TEST(MillisDeadline, ALongStaleDeadlineStaysDue) {
  g_mock_millis = 1000000;
  uint32_t at = g_mock_millis + 5000;          // an alert's end, say
  for (int day = 1; day <= 48; day++) {        // never looked at again for 48 days
    g_mock_millis += 86400000u;
    ASSERT_TRUE(millisDue(at)) << "day " << day;
  }
}

TEST(MillisDeadline, NoneAndClearedDeadlinesNeverComeRound) {
  // a deadline never set: not "to come" at any point in the 49.7 days
  for (uint64_t t = 0; t < (1ull << 32); t += 3600000u) {
    g_mock_millis = (uint32_t)t;
    ASSERT_FALSE(millisPending(0)) << t;
  }
  // an alert's end, checked every pass while it shows, is forgotten once passed
  g_mock_millis = 1000000;
  unsigned long expiry = g_mock_millis + 5000;
  EXPECT_TRUE(millisPendingOrClear(expiry));
  g_mock_millis += 5000;
  EXPECT_FALSE(millisPendingOrClear(expiry));
  EXPECT_EQ(0ul, expiry);
  for (uint64_t t = 0; t < (1ull << 32); t += 3600000u) {
    g_mock_millis = 1005000u + (uint32_t)t;
    ASSERT_FALSE(millisPendingOrClear(expiry)) << t;
  }
  // "within 5 s of": true for 5 s, across the wrap too
  g_mock_millis = 0xFFFFFFFFu - 1000;
  uint32_t since = g_mock_millis;
  EXPECT_TRUE(millisWithin(since, 5000));
  g_mock_millis += 4999;
  EXPECT_TRUE(millisWithin(since, 5000));
  g_mock_millis += 1;
  EXPECT_FALSE(millisWithin(since, 5000));
}

TEST(MillisDeadline, UserDelaysStayInsideTheDay) {
  g_mock_millis = 777;
  EXPECT_EQ(777u + 15000u, millisAhead(15000));
  uint32_t far = millisAhead(100000u * 1000u);  // 27.8 hours asked for
  EXPECT_TRUE(millisPending(far));              // not "due at once"
  g_mock_millis += MILLIS_DEADLINE_MAX_AHEAD - 2;
  EXPECT_TRUE(millisPending(far));
  g_mock_millis += 2;
  EXPECT_TRUE(millisDue(far));
}

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
