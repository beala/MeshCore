#pragma once

#include <Utils.h>
#include <string.h>

/**
 * Channels whose key anyone can work out: the Public channel, and hashtag channels (the key
 * is the first 16 bytes of sha256 of the name, '#' included).
 *
 * Holding such a key proves nothing about the sender, so a v2 packet on one of these must not
 * switch the channel to v2 by itself: any stranger could do it, and stock firmware would stop
 * reading what this radio sends there. The user can still set v2 by hand.
 */
namespace wellknown {

// base64 "izOH6cXN6mrJ5e26oRXNcg=="
static const uint8_t PUBLIC_KEY[16] = { 0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
                                        0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72 };

/** \param secret  the channel's 32-byte secret (a 16-byte key has its last 16 bytes zero) */
inline bool isPublicKey(const uint8_t* secret) {
  static const uint8_t zero[16] = { 0 };
  return memcmp(secret, PUBLIC_KEY, 16) == 0 && memcmp(&secret[16], zero, 16) == 0;
}

/** True if 'secret' is the hashtag key for 'name' as written, or for 'name' in lower case. */
inline bool isHashtagKey(const char* name, const uint8_t* secret) {
  static const uint8_t zero[16] = { 0 };
  if (name == NULL || name[0] != '#' || memcmp(&secret[16], zero, 16) != 0) return false;
  char lower[64];
  size_t n = strlen(name);
  if (n >= sizeof(lower)) return false;
  for (size_t i = 0; i < n; i++) lower[i] = (name[i] >= 'A' && name[i] <= 'Z') ? (char)(name[i] + 32) : name[i];
  uint8_t key[16];
  mesh::Utils::sha256(key, sizeof(key), (const uint8_t*)name, (int)n);
  if (memcmp(key, secret, 16) == 0) return true;
  mesh::Utils::sha256(key, sizeof(key), (const uint8_t*)lower, (int)n);
  return memcmp(key, secret, 16) == 0;
}

/** \param name  the channel's name, or NULL if not known (then only the Public key is recognised) */
inline bool isWellKnownKey(const char* name, const uint8_t* secret) {
  return isPublicKey(secret) || isHashtagKey(name, secret);
}

}  // namespace wellknown
