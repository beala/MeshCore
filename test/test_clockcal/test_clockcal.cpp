#include <gtest/gtest.h>
#include <helpers/ClockCal.h>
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

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
