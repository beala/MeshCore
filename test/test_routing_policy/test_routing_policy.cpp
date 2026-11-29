#include <gtest/gtest.h>
#include "helpers/RoutingPolicy.h"

using namespace mesh;

static Packet makeFlood(uint8_t route_type, uint8_t payload_type, uint8_t hops) {
    Packet p;
    p.header = route_type | (payload_type << PH_TYPE_SHIFT);
    p.setPathHashSizeAndCount(1, hops);
    p.payload_len = 1;
    if (route_type == ROUTE_TYPE_TRANSPORT_FLOOD) {
        p.transport_codes[0] = 1;  // has to be non-zero
    }
    return p;
}

TEST(FloodHopLimit, UnscopedFloodIsDroppedAtFirstHopWhenMaxUnscopedIsZero) {
    auto pkt = makeFlood(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_RESPONSE, 0);
    EXPECT_TRUE(isFloodHopLimitExceeded(&pkt, 64, 0, 8));
}

TEST(FloodHopLimit, ScopedFloodIsForwardedWhenMaxUnscopedIsZero) {
    for (uint8_t hops = 0; hops < 4; hops++) {
        auto pkt = makeFlood(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_RESPONSE, hops);
        EXPECT_FALSE(isFloodHopLimitExceeded(&pkt, 64, 0, 8)) << "hops=" << (int)hops;
    }
}

TEST(FloodHopLimit, UnscopedFloodSurvivesUpToMaxUnscopedHops) {
    // matches the reported workaround: raising flood.max.unscoped to the expected hop count
    auto ok = makeFlood(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_RESPONSE, 2);
    EXPECT_FALSE(isFloodHopLimitExceeded(&ok, 64, 3, 8));

    auto too_far = makeFlood(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_RESPONSE, 3);
    EXPECT_TRUE(isFloodHopLimitExceeded(&too_far, 64, 3, 8));
}

TEST(FloodHopLimit, ScopedFloodStillHonoursFloodMaxAndAdvertMax) {
    auto beyond_max = makeFlood(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_RESPONSE, 5);
    EXPECT_TRUE(isFloodHopLimitExceeded(&beyond_max, 5, 64, 8));

    auto advert = makeFlood(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_ADVERT, 8);
    EXPECT_TRUE(isFloodHopLimitExceeded(&advert, 64, 64, 8));
}

// flood.max.unscoped=0 hits adverts too, well before flood_max_advert applies: a node
// still advertising un-scoped is invisible past its immediate neighbours
TEST(FloodHopLimit, UnscopedAdvertIsAlsoDroppedAtHopZero) {
    auto advert = makeFlood(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 0);
    EXPECT_TRUE(isFloodHopLimitExceeded(&advert, 64, 0, 8));

    auto scoped = makeFlood(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_ADVERT, 0);
    EXPECT_FALSE(isFloodHopLimitExceeded(&scoped, 64, 0, 8));
}

TEST(ReplyRoute, FloodRequestGetsAPathReturn) {
    EXPECT_EQ(REPLY_ROUTE_PATH_RETURN,
              chooseReplyRoute(true, false, false));
    EXPECT_EQ(REPLY_ROUTE_PATH_RETURN,
              chooseReplyRoute(true, false, true));
}

TEST(ReplyRoute, DirectRequestWithSuppliedPathRepliesDirect) {
    EXPECT_EQ(REPLY_ROUTE_DIRECT_SUPPLIED, chooseReplyRoute(false, true, false));
}

// the reported bug: a DIRECT login (app already has a path) was answered by flooding, even
// with an out_path stored. Under flood.max.unscoped=0 that reply never arrives.
TEST(ReplyRoute, DirectRequestWithKnownOutPathRepliesDirect) {
    EXPECT_EQ(REPLY_ROUTE_DIRECT_OUT_PATH,
              chooseReplyRoute(false, false, true));
}

TEST(ReplyRoute, SuppliedPathWinsOverStoredOutPath) {
    EXPECT_EQ(REPLY_ROUTE_DIRECT_SUPPLIED, chooseReplyRoute(false, true, true));
}

TEST(ReplyRoute, DirectRequestWithNoReturnPathFallsBackToFlood) {
    EXPECT_EQ(REPLY_ROUTE_FLOOD, chooseReplyRoute(false, false, false));
}

TEST(ReplyScope, MirrorsTheRequestScopeWhenKnown) {
    EXPECT_EQ(REPLY_SCOPE_REQUEST, chooseReplyScope(true,
                                                    false,
                                                    false));
    EXPECT_EQ(REPLY_SCOPE_REQUEST, chooseReplyScope(true, false, true));
}

// un-scoped is itself a known scope, so mirror it. Replying scoped would change a path that
// works today, and repeaters not holding our default Region would drop it anyway.
TEST(ReplyScope, RepliesUnscopedToAnUnscopedFloodEvenWhenADefaultScopeExists) {
    EXPECT_EQ(REPLY_SCOPE_NONE, chooseReplyScope(false,
                                                 true,
                                                 true));
}

// second half of the bug: a DIRECT request carries no transport codes, so recv_pkt_region is
// always NULL. Un-scoped is dropped under flood.max.unscoped=0, and floods the mesh otherwise.
TEST(ReplyScope, FallsBackToDefaultScopeWhenRequestScopeUnknown) {
    EXPECT_EQ(REPLY_SCOPE_DEFAULT, chooseReplyScope(false,
                                                    false,
                                                    true));
}

TEST(ReplyScope, SendsUnscopedOnlyWhenNoScopeIsAvailableAtAll) {
    EXPECT_EQ(REPLY_SCOPE_NONE, chooseReplyScope(false, false, false));
    EXPECT_EQ(REPLY_SCOPE_NONE, chooseReplyScope(false, true, false));
}

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}

// ---- admins-only routing ('set route admins') ----

static const uint8_t ADMIN_HASH = 0xA1;
static const uint8_t OTHER_HASH = 0x42;
static uint8_t ADMIN_KEY[PUB_KEY_SIZE];

struct AdminFilter {
  bool fwd(const Packet& p) {
    return isAdminsOnlyForwardAllowed(&p,
      [](const uint8_t* h) { return *h == ADMIN_HASH; },
      [](const uint8_t* k) { return memcmp(k, ADMIN_KEY, PUB_KEY_SIZE) == 0; });
  }
};

static Packet makeAddressed(uint8_t route_type, uint8_t payload_type, uint8_t dest, uint8_t src) {
  Packet p;
  p.header = route_type | (payload_type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, 1);
  p.payload[0] = dest;
  p.payload[1] = src;
  p.payload_len = 20;
  return p;
}

static Packet makeLogin(uint8_t route_type, const uint8_t* sender_key) {
  Packet p;
  p.header = route_type | (PAYLOAD_TYPE_ANON_REQ << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, 0);
  p.payload[0] = OTHER_HASH;
  memcpy(&p.payload[1], sender_key, PUB_KEY_SIZE);
  p.payload_len = 1 + PUB_KEY_SIZE + 18;
  return p;
}

static Packet makeOther(uint8_t route_type, uint8_t payload_type) {
  Packet p;
  p.header = route_type | (payload_type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, 1);
  p.payload_len = 10;
  return p;
}

static const uint8_t ADDRESSED[] = { PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_PATH };
static const uint8_t ROUTES[] = { ROUTE_TYPE_FLOOD, ROUTE_TYPE_TRANSPORT_FLOOD, ROUTE_TYPE_DIRECT, ROUTE_TYPE_TRANSPORT_DIRECT };

TEST(AdminsOnly, AddressedPacketsToOrFromAnAdminAreForwarded) {
  AdminFilter f;
  for (uint8_t t : ADDRESSED) for (uint8_t r : ROUTES) {
    EXPECT_TRUE(f.fwd(makeAddressed(r, t, ADMIN_HASH, OTHER_HASH))) << "to admin, type=" << (int)t << " route=" << (int)r;
    EXPECT_TRUE(f.fwd(makeAddressed(r, t, OTHER_HASH, ADMIN_HASH))) << "from admin, type=" << (int)t << " route=" << (int)r;
  }
}

TEST(AdminsOnly, AddressedPacketsBetweenOthersAreDropped) {
  AdminFilter f;
  for (uint8_t t : ADDRESSED) for (uint8_t r : ROUTES) {
    EXPECT_FALSE(f.fwd(makeAddressed(r, t, OTHER_HASH, 0x43))) << "type=" << (int)t << " route=" << (int)r;
  }
}

TEST(AdminsOnly, TruncatedAddressedPacketIsDropped) {
  AdminFilter f;
  auto p = makeAddressed(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, ADMIN_HASH, ADMIN_HASH);
  p.payload_len = 1;
  EXPECT_FALSE(f.fwd(p));
}

TEST(AdminsOnly, LoginsOnlyFromAnAdminKey) {
  AdminFilter f;
  memset(ADMIN_KEY, 0x5A, sizeof(ADMIN_KEY));
  uint8_t other_key[PUB_KEY_SIZE];
  memset(other_key, 0x5A, sizeof(other_key));
  other_key[PUB_KEY_SIZE - 1] = 0x00;   // same hash byte, different key
  for (uint8_t r : ROUTES) {
    EXPECT_TRUE(f.fwd(makeLogin(r, ADMIN_KEY))) << "route=" << (int)r;
    EXPECT_FALSE(f.fwd(makeLogin(r, other_key))) << "route=" << (int)r;
  }
  auto short_login = makeLogin(ROUTE_TYPE_FLOOD, ADMIN_KEY);
  short_login.payload_len = PUB_KEY_SIZE;
  EXPECT_FALSE(f.fwd(short_login));
}

TEST(AdminsOnly, LoginToAnAdminHashIsNotEnough) {
  AdminFilter f;
  memset(ADMIN_KEY, 0x5A, sizeof(ADMIN_KEY));
  uint8_t other_key[PUB_KEY_SIZE];
  memset(other_key, 0x11, sizeof(other_key));
  auto p = makeLogin(ROUTE_TYPE_FLOOD, other_key);
  p.payload[0] = ADMIN_HASH;
  EXPECT_FALSE(f.fwd(p));
}

TEST(AdminsOnly, NonRouteFloodsAreForwarded) {
  AdminFilter f;
  const uint8_t types[] = { PAYLOAD_TYPE_ADVERT, PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA, PAYLOAD_TYPE_ACK,
                            PAYLOAD_TYPE_MULTIPART, PAYLOAD_TYPE_CONTROL, PAYLOAD_TYPE_RAW_CUSTOM };
  for (uint8_t t : types) {
    EXPECT_TRUE(f.fwd(makeOther(ROUTE_TYPE_FLOOD, t))) << "type=" << (int)t;
    EXPECT_TRUE(f.fwd(makeOther(ROUTE_TYPE_TRANSPORT_FLOOD, t))) << "type=" << (int)t;
  }
}

TEST(AdminsOnly, UnaddressedDirectAcksAndTracesAreForwarded) {
  AdminFilter f;
  for (uint8_t t : { PAYLOAD_TYPE_ACK, PAYLOAD_TYPE_MULTIPART, PAYLOAD_TYPE_TRACE }) {
    EXPECT_TRUE(f.fwd(makeOther(ROUTE_TYPE_DIRECT, t))) << "type=" << (int)t;
  }
}

TEST(AdminsOnly, OtherDirectPacketsAreDropped) {
  AdminFilter f;
  for (uint8_t t : { PAYLOAD_TYPE_ADVERT, PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA, PAYLOAD_TYPE_RAW_CUSTOM }) {
    EXPECT_FALSE(f.fwd(makeOther(ROUTE_TYPE_DIRECT, t))) << "type=" << (int)t;
    EXPECT_FALSE(f.fwd(makeOther(ROUTE_TYPE_TRANSPORT_DIRECT, t))) << "type=" << (int)t;
  }
}
