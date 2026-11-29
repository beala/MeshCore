#pragma once

#include <Packet.h>

namespace mesh {

/**
 * \brief  Test a flood packet against the configured hop limits.
 * \param  packet  inbound flood packet (caller has already checked isRouteFlood())
 * \param  flood_max            max hops for any flood packet
 * \param  flood_max_unscoped   max hops for ROUTE_TYPE_FLOOD (ie. un-scoped) packets
 * \param  flood_max_advert     max hops for ADVERT packets
 * \returns  true if the packet has exceeded a limit, and must not be forwarded
 */
inline bool isFloodHopLimitExceeded(const Packet* packet, uint8_t flood_max,
                                    uint8_t flood_max_unscoped, uint8_t flood_max_advert) {
  uint8_t hops = packet->getPathHashCount();
  if (hops >= flood_max) return true;
  if (packet->getRouteType() == ROUTE_TYPE_FLOOD && hops >= flood_max_unscoped) return true;
  if (packet->getRouteType() == ROUTE_TYPE_TRANSPORT_FLOOD && packet->transport_codes[0] == 0 && hops >= flood_max_unscoped) return true;  // scope 0, treat as unscoped
  if (packet->getPayloadType() == PAYLOAD_TYPE_ADVERT && hops >= flood_max_advert) return true;
  return false;
}

/**
 * \brief  Admins-only routing ('set route admins'), for a mobile repeater such as a car.
 *
 *  Floods that build a direct route (TXT_MSG, REQ, RESPONSE, PATH, ANON_REQ) are relayed
 *  only when an admin is the source or destination, so the repeater's hash lands only in
 *  paths that end at an admin. Direct packets of those types: the same test. Direct ACK,
 *  MULTIPART (ACKs) and TRACE carry no addresses and are let through: the repeater is only
 *  ever in admin paths. Any other direct packet is dropped. Every other flood (adverts,
 *  channel messages, flood ACKs, ...) is relayed as usual: those never become a route.
 *
 * \param  is_admin_hash  bool(const uint8_t* hash): a 1-byte (PATH_HASH_SIZE) node hash
 *                        matches an admin. Hashes are short, so other nodes can match too.
 * \param  is_admin_key   bool(const uint8_t* pub_key): a full public key is an admin's
 * \returns  true if the packet may be forwarded
 */
template <typename IsAdminHash, typename IsAdminKey>
bool isAdminsOnlyForwardAllowed(const Packet* packet, IsAdminHash is_admin_hash, IsAdminKey is_admin_key) {
  switch (packet->getPayloadType()) {
    case PAYLOAD_TYPE_TXT_MSG:
    case PAYLOAD_TYPE_REQ:
    case PAYLOAD_TYPE_RESPONSE:
    case PAYLOAD_TYPE_PATH:    // dest hash, src hash, MAC + data
      if (packet->payload_len < 2 * PATH_HASH_SIZE) return false;
      return is_admin_hash(&packet->payload[0]) || is_admin_hash(&packet->payload[PATH_HASH_SIZE]);
    case PAYLOAD_TYPE_ANON_REQ:   // dest hash, sender's pub key, MAC + data: a login, the sender must be an admin
      if (packet->payload_len < PATH_HASH_SIZE + PUB_KEY_SIZE) return false;
      return is_admin_key(&packet->payload[PATH_HASH_SIZE]);
    case PAYLOAD_TYPE_ACK:
    case PAYLOAD_TYPE_MULTIPART:
    case PAYLOAD_TYPE_TRACE:
      return true;
    default:
      return !packet->isRouteDirect();
  }
}

/**
 * \brief  How a server routes a reply back to the requesting client.
 */
enum ReplyRoute : uint8_t {
  REPLY_ROUTE_PATH_RETURN,       // request arrived by flood: reply with a PATH return, flooded back
  REPLY_ROUTE_DIRECT_SUPPLIED,   // reply DIRECT, along the return path supplied in the request
  REPLY_ROUTE_DIRECT_OUT_PATH,   // reply DIRECT, along the out_path already stored for this client
  REPLY_ROUTE_FLOOD,             // no return path known: flood the reply
};

/**
 * \param  inbound_is_flood    the request arrived as a flood packet
 * \param  have_supplied_path  the request payload carried an explicit reply path
 * \param  have_out_path       this server already has a stored out_path for the client
 */
inline ReplyRoute chooseReplyRoute(bool inbound_is_flood, bool have_supplied_path, bool have_out_path) {
  if (inbound_is_flood) return REPLY_ROUTE_PATH_RETURN;
  if (have_supplied_path) return REPLY_ROUTE_DIRECT_SUPPLIED;
  if (have_out_path) return REPLY_ROUTE_DIRECT_OUT_PATH;
  return REPLY_ROUTE_FLOOD;
}

/**
 * \brief  Which transport scope a flooded reply should be sent with.
 */
enum ReplyScope : uint8_t {
  REPLY_SCOPE_REQUEST,   // re-use the scope the request arrived on
  REPLY_SCOPE_DEFAULT,   // fall back to this node's default region scope
  REPLY_SCOPE_NONE,      // send un-scoped (ROUTE_TYPE_FLOOD)
};

/**
 * \param  request_scope_known         request arrived scoped, and we resolved its Region's key
 * \param  request_was_unscoped_flood  request arrived as an un-scoped flood
 * \param  default_scope_known         this node has a default Region with a usable transport key
 */
inline ReplyScope chooseReplyScope(bool request_scope_known, bool request_was_unscoped_flood,
                                   bool default_scope_known) {
  if (request_scope_known) return REPLY_SCOPE_REQUEST;
  if (request_was_unscoped_flood) return REPLY_SCOPE_NONE;  // requester chose un-scoped, so mirror it
  if (default_scope_known) return REPLY_SCOPE_DEFAULT;      // scope unknowable: DIRECT, or unresolved Region
  return REPLY_SCOPE_NONE;
}

}
