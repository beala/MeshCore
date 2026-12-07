#include <gtest/gtest.h>
#include <string.h>
#include "helpers/FlashWear.h"

using namespace flashwear;

static Stats fresh() { Stats s; memset(&s, 0, sizeof(s)); s.page_base = 0xD4000; return s; }

TEST(FlashWear, WritesInOnePageCostOneEraseAtSync) {
  Stats s = fresh(); Tracker t(&s);
  t.write(0xD4000, 128, true);
  t.write(0xD4080, 128, true);
  t.write(0xD4F80, 128, true);
  EXPECT_EQ(s.erases, 0u);          // still in the cache
  t.sync();
  EXPECT_EQ(s.erases, 1u);
  EXPECT_EQ(s.page[0], 1);
  EXPECT_EQ(s.bytes, 384u);
  EXPECT_EQ(s.syncs, 1u);
}

TEST(FlashWear, MovingToAnotherPageFlushesTheFirst) {
  Stats s = fresh(); Tracker t(&s);
  t.write(0xD4000, 128, true);
  t.write(0xD5000, 128, true);      // page 0 is written out
  EXPECT_EQ(s.erases, 1u);
  t.write(0xD4000, 128, true);      // and page 1; back to page 0
  EXPECT_EQ(s.erases, 2u);
  t.sync();
  EXPECT_EQ(s.erases, 3u);
  EXPECT_EQ(s.page[0], 2);
  EXPECT_EQ(s.page[1], 1);
}

TEST(FlashWear, SyncWithNothingWrittenErasesNothing) {
  Stats s = fresh(); Tracker t(&s);
  t.sync(); t.sync();
  EXPECT_EQ(s.erases, 0u);
  EXPECT_EQ(s.syncs, 2u);
}

TEST(FlashWear, AWriteAcrossAPageBoundaryTouchesBoth) {
  Stats s = fresh(); Tracker t(&s);
  t.write(0xD4FC0, 128, true);
  t.sync();
  EXPECT_EQ(s.erases, 2u);
  EXPECT_EQ(s.page[0], 1);
  EXPECT_EQ(s.page[1], 1);
}

TEST(FlashWear, AFilesystemEraseCountsNoBytes) {
  Stats s = fresh(); Tracker t(&s);
  t.write(0xD4000, 128, false);
  t.sync();
  EXPECT_EQ(s.bytes, 0u);
  EXPECT_EQ(s.erases, 1u);
}

TEST(FlashWear, PagesOutsideTheTableStillCountInTheTotal) {
  Stats s = fresh(); Tracker t(&s);
  t.write(0x1000, 16, true);
  t.sync();
  t.write(0xD4000 + Stats::PAGES * PAGE, 16, true);
  t.sync();
  EXPECT_EQ(s.erases, 2u);
  uint32_t n; t.hottest(&n);
  EXPECT_EQ(n, 0u);
}

TEST(FlashWearTime, AddsUpBetweenCalls) {
  Stats s = fresh();
  addTime(s, 1000, true);
  addTime(s, 3601000, false);
  EXPECT_NEAR(hoursCounted(s), 1.0, 1e-9);
}

// The stats survive a reset; millis() starts again from 0. Taking the difference from the kept reading
// added up to 49.7 days at every restart (a node up 36 hours with four restarts read 4780 hours).
TEST(FlashWearTime, ARestartAddsNoTime) {
  Stats s = fresh();
  addTime(s, 500, true);
  addTime(s, 2 * 3600000u + 500, false);      // two hours up, then a reset
  for (int restart = 0; restart < 4; restart++) {
    addTime(s, 300, true);                    // first call after the reset: millis() is small again
    addTime(s, 3600000u + 300, false);        // an hour later
  }
  EXPECT_NEAR(hoursCounted(s), 6.0, 1e-9);
}

TEST(FlashWearTime, CountsAcrossTheMillisWrapAndPast49Days) {
  Stats s = fresh();
  addTime(s, 0xFFFFF000u, true);
  addTime(s, 0x00001000u, false);             // millis() wrapped in between
  EXPECT_EQ(s.ms_lo, 0x2000u);
  for (int i = 0; i < 4; i++) addTime(s, (i % 2) ? 0x00001000u : 0x80001000u, false);   // 4 x 24.86 days
  EXPECT_EQ(s.ms_hi, 2u);
  EXPECT_NEAR(hoursCounted(s) / 24, 99.42, 0.01);
}

TEST(FlashWearTime, ASlowRateKeepsADecimal) {
  EXPECT_EQ(rateDecimals(0.36), 1);
  EXPECT_EQ(rateDecimals(9.9), 1);
  EXPECT_EQ(rateDecimals(10), 0);
  EXPECT_EQ(rateDecimals(13800), 0);
}

TEST(FlashWear, HottestPage) {
  Stats s = fresh(); Tracker t(&s);
  for (int i = 0; i < 5; i++) { t.write(0xD6000, 8, true); t.sync(); }
  t.write(0xD4000, 8, true); t.sync();
  uint32_t n;
  EXPECT_EQ(t.hottest(&n), 2);
  EXPECT_EQ(n, 5u);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
