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
