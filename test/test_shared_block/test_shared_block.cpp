#include <gtest/gtest.h>
#include <helpers/SharedBlock.h>

namespace {

int live = 0;   // tenants built and not yet destroyed

struct Small {
  int a = 7;
  uint8_t bytes[16];
  Small() { live++; }
  ~Small() { live--; }
};

struct Big {
  double d = 1.5;
  uint32_t words[60];
  Big() { live++; }
  ~Big() { live--; }
};

enum : uint8_t { A = 1, B = 2 };
typedef SharedBlock<MaxSize<Small, Big>::value> Block;

TEST(SharedBlock, SizedForTheBiggest) {
  EXPECT_EQ(Block::SIZE, sizeof(Big));
  EXPECT_GE(Block::SIZE, sizeof(Small));
}

TEST(SharedBlock, ClaimBuildsAZeroedTenant) {
  live = 0;
  Block b;
  Small* s = b.claim<Small>(A);
  ASSERT_NE(s, nullptr);
  EXPECT_EQ(s->a, 7);   // its constructor ran
  for (uint8_t x : s->bytes) EXPECT_EQ(x, 0);   // and everything it didn't set is zero
  EXPECT_EQ(b.owner(), A);
  EXPECT_EQ(b.get<Small>(A), s);
  EXPECT_EQ(live, 1);
}

TEST(SharedBlock, OnlyTheHolderGetsIt) {
  live = 0;
  Block b;
  EXPECT_EQ(b.get<Small>(A), nullptr);   // nobody holds it yet
  b.claim<Small>(A);
  EXPECT_EQ(b.get<Big>(B), nullptr);
  EXPECT_NE(b.get<Small>(A), nullptr);
}

TEST(SharedBlock, ClaimTakesItFromTheLastHolder) {
  live = 0;
  Block b;
  Small* s = b.claim<Small>(A);
  s->a = 99;
  memset(s->bytes, 0xAB, sizeof(s->bytes));
  Big* g = b.claim<Big>(B);
  EXPECT_EQ(live, 1);   // the Small was destroyed, the Big built
  EXPECT_EQ(b.owner(), B);
  EXPECT_EQ(b.get<Small>(A), nullptr);
  EXPECT_EQ(g->d, 1.5);
  for (uint32_t w : g->words) EXPECT_EQ(w, 0u);   // none of A's bytes show through
  Small* again = b.claim<Small>(A);
  EXPECT_EQ(again->a, 7);   // fresh, not the 99 from before
  for (uint8_t x : again->bytes) EXPECT_EQ(x, 0);
  EXPECT_EQ(live, 1);
}

TEST(SharedBlock, ReleaseOnlyByTheHolder) {
  live = 0;
  Block b;
  b.claim<Small>(A);
  b.release(B);   // not B's to give back
  EXPECT_EQ(b.owner(), A);
  EXPECT_EQ(live, 1);
  b.release(A);
  EXPECT_EQ(b.owner(), Block::NOBODY);
  EXPECT_EQ(b.get<Small>(A), nullptr);
  EXPECT_EQ(live, 0);
}

TEST(SharedBlock, NobodyCantClaim) {
  Block b;
  EXPECT_EQ(b.claim<Small>(Block::NOBODY), nullptr);
  EXPECT_EQ(b.owner(), Block::NOBODY);
}

TEST(SharedBlock, DestroysItsTenant) {
  live = 0;
  {
    Block b;
    b.claim<Big>(B);
    EXPECT_EQ(live, 1);
  }
  EXPECT_EQ(live, 0);
}

}  // namespace

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
