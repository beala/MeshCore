// Quiet channels: the table, the 5-minute window and the count (src/helpers/QuietChannels.h)
#include <gtest/gtest.h>
#include <helpers/QuietChannels.h>

static const uint8_t A[QUIET_ID_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };
static const uint8_t B[QUIET_ID_LEN] = { 9, 2, 3, 4, 5, 6, 7, 8 };

struct Table {
  uint8_t ids[QUIET_MAX * QUIET_ID_LEN];
  Table() { memset(ids, 0, sizeof(ids)); }
};

TEST(Quiet, NothingIsQuietAtFirst) {
  Table t;
  QuietChannels q(t.ids);
  EXPECT_EQ(0, q.count());
  EXPECT_FALSE(q.drops(A, 1000));
  EXPECT_EQ(-1, q.find(A));
}

TEST(Quiet, AQuietChannelDropsAndCountsOthersDont) {
  Table t;
  QuietChannels q(t.ids);
  int i = q.add(A);
  ASSERT_GE(i, 0);
  EXPECT_TRUE(q.drops(A, 1000));
  EXPECT_TRUE(q.drops(A, 2000));
  EXPECT_FALSE(q.drops(B, 2000));
  EXPECT_EQ(2, q.dropped(i));
}

TEST(Quiet, ASendOpensItForFiveMinutes) {
  Table t;
  QuietChannels q(t.ids);
  int i = q.add(A);
  q.sent(A, 10000);
  EXPECT_FALSE(q.drops(A, 10001));
  EXPECT_FALSE(q.drops(A, 10000 + QUIET_OPEN_MS - 1));
  EXPECT_TRUE(q.drops(A, 10000 + QUIET_OPEN_MS));
  EXPECT_FALSE(q.anyOpen());   // noticed and closed
  EXPECT_EQ(1, q.dropped(i));
}

TEST(Quiet, AnotherSendStartsTheFiveMinutesAgain) {
  Table t;
  QuietChannels q(t.ids);
  int i = q.add(A);
  q.sent(A, 10000);
  q.sent(A, 10000 + QUIET_OPEN_MS - 1000);
  EXPECT_FALSE(q.drops(A, 10000 + QUIET_OPEN_MS + 5000));
  EXPECT_EQ(QUIET_OPEN_MS - 6000, q.openFor(i, 10000 + QUIET_OPEN_MS + 5000));
}

TEST(Quiet, AMessageHeardDoesntKeepItOpen) {
  Table t;
  QuietChannels q(t.ids);
  q.add(A);
  q.sent(A, 0);
  for (uint32_t ms = 1000; ms < QUIET_OPEN_MS; ms += 1000) EXPECT_FALSE(q.drops(A, ms));
  EXPECT_TRUE(q.drops(A, QUIET_OPEN_MS + 1));
}

TEST(Quiet, ASendOnAnotherChannelOpensNothing) {
  Table t;
  QuietChannels q(t.ids);
  q.add(A);
  q.sent(B, 1000);
  EXPECT_FALSE(q.anyOpen());
  EXPECT_TRUE(q.drops(A, 1001));
}

TEST(Quiet, OpenAndCloseByHand) {
  Table t;
  QuietChannels q(t.ids);
  int i = q.add(A);
  q.open(i, 500);
  EXPECT_FALSE(q.drops(A, 600));
  q.close(i);
  EXPECT_TRUE(q.drops(A, 700));
  q.open(i, 800);
  q.add(A);   // '/quiet on' again closes it and keeps the count
  EXPECT_TRUE(q.drops(A, 900));
  EXPECT_EQ(2, q.dropped(i));
}

TEST(Quiet, TheWindowWorksAcrossTheMillisWrap) {
  Table t;
  QuietChannels q(t.ids);
  q.add(A);
  uint32_t start = 0xFFFFFFFFu - 1000;   // a second before millis() wraps
  q.sent(A, start);
  EXPECT_FALSE(q.drops(A, start + 2000));                 // after the wrap
  EXPECT_FALSE(q.drops(A, start + QUIET_OPEN_MS - 1));
  EXPECT_TRUE(q.drops(A, start + QUIET_OPEN_MS + 1));
}

TEST(Quiet, TickClosesAWindowSoItCantReopenAfterAWrap) {
  Table t;
  QuietChannels q(t.ids);
  q.add(A);
  q.sent(A, 1000);
  q.tick(1000 + QUIET_OPEN_MS);
  EXPECT_FALSE(q.anyOpen());
  // 30 days on, the old deadline would look like the future again
  EXPECT_TRUE(q.drops(A, 1000 + QUIET_OPEN_MS + 0x80000000u + 5000));
}

TEST(Quiet, RemoveFreesThePlaceAndTheTableFills) {
  Table t;
  QuietChannels q(t.ids);
  uint8_t id[QUIET_ID_LEN] = { 0 };
  for (int k = 0; k < QUIET_MAX; k++) {
    id[0] = (uint8_t) (k + 1);
    EXPECT_GE(q.add(id), 0);
  }
  EXPECT_EQ(QUIET_MAX, q.count());
  EXPECT_EQ(-1, q.add(A));
  id[0] = 3;
  int i = q.find(id);
  ASSERT_GE(i, 0);
  q.drops(id, 0);
  q.remove(i);
  EXPECT_FALSE(q.drops(id, 0));
  EXPECT_EQ(i, q.add(A));
  EXPECT_EQ(0, q.dropped(i));   // the count belonged to the channel that left
}

TEST(Quiet, TheCountStopsAtItsLimit) {
  Table t;
  QuietChannels q(t.ids);
  int i = q.add(A);
  for (int k = 0; k < 70000; k++) q.drops(A, 0);
  EXPECT_EQ(65535, q.dropped(i));
}

TEST(Quiet, ResetClosesAndClearsTheCountsButKeepsTheChannels) {
  Table t;
  QuietChannels q(t.ids);
  int i = q.add(A);
  q.drops(A, 0);
  q.open(i, 0);
  q.reset();
  EXPECT_EQ(0, q.dropped(i));
  EXPECT_TRUE(q.drops(A, 1));
}

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
