# Pre-shared keys for contacts

**Status:** experimental and opt-in, like [encryption v2](crypto_v2.md), which it builds on. Companion firmware only.

## In plain terms

### The problem

When two radios message each other directly, they work out a shared secret from their public keys (X25519). Nobody has to exchange anything in private first, which is why it's convenient. It also has a weakness:

- Public keys are broadcast in adverts, and the secret between two radios never changes.
- Radio traffic is easy to record from a long way off.
- So if X25519 is ever broken, by a large quantum computer or by a better attack, whoever kept a recording can read **every direct message the two radios ever sent each other**, including ones sent years earlier.

This is called "record now, decrypt later". It is why security agencies tell people to move off this kind of cryptography before it is broken, not after.

### What a pre-shared key does

You and a contact agree on a random 256-bit key and each type it into your own radio. From then on, messages between you are encrypted with a secret made from **both** the X25519 secret and that key.

- Someone who breaks X25519 still can't read your messages: they also need the key, and it was never sent over the radio.
- It adds nothing to the size of a message.
- Messages between you use [v2 encryption](crypto_v2.md) only (`v2only`).

### Setting it up

Both radios need this firmware, and each must have the other as a chat contact. The commands go in the Radio console in the app, or over USB.

1. On one radio: `set psk new Alice`. It replies with a check value and the key:
   `OK - Alice: check 649e26be. Key for their radio: a0a1…bebf`
2. Give the key to Alice **in person**. Don't send it over the mesh, and prefer not to send it over the internet either: most of the internet is protected by the same kind of cryptography this key is meant to outlast.
3. On Alice's radio: `set psk a0a1…bebf Bob`. It replies with its own check value.
4. Compare the two check values. If they match, both radios have the same key.

Between steps 1 and 3 your messages to each other aren't delivered: a radio with a key for a contact only accepts messages made with that key.

`/crypto` in the chat with Alice, or `get psk Alice`, shows whether a key is set, and its check value. `get psk` lists everyone with one. `set psk none Alice` removes it, on both radios.

### What it doesn't fix

- **A stolen radio.** The key is stored on the radio. Someone who takes the radio, or copies its storage, gets the key and can read recorded messages.
- **The key sits in your app's history.** `set psk new` shows the key in the Radio console chat, and typing it on the other radio puts it in that app's console chat too. Delete those messages if your phone is a concern.
- **Forged adverts and logins.** Adverts are signed with Ed25519, which has the same weakness as X25519. Someone who breaks it can pretend to be any radio in an advert. They still can't read or forge messages protected by a pre-shared key.
- **Channels, repeaters, room servers and sensors.** Keys are only for chat contacts. A private channel with a random secret is already protected in the same way; public and hashtag channels are not private at all.
- **Who is talking.** Which radios are talking, how often, and how much is still visible.

### Good to know

- **Up to 16 contacts** can have a key.
- **Copying a radio** (`clone send`) copies the keys too. Both radios need firmware that knows about them.
- **Removing a contact keeps its key.** If the contact comes back, by an advert or by adding it again, it is still protected. `get psk` shows such keys as "(not a contact)"; remove one with `set psk none` and the first 8 or more characters of the public key it shows.
- **Keys can only be set on the radio itself**, not by a remote admin.
- **If the saved keys are lost** (storage corruption), the radio can't tell which chat contacts had one. It then sends nothing readable to any chat contact, and accepts nothing from them, until you run `set crypto.recover` and set the keys again. `get crypto` and `get psk` show a warning.

---

# Technical details

## Derivation

```
secret' = HMAC-SHA256(key = psk, msg = "MeshCore contact PSK v1" || secret)
```

- `secret` is the 32-byte X25519 shared secret of the two identities.
- `psk` is 32 bytes.
- The string is ASCII with no terminating NUL.

`secret'` replaces `secret` everywhere the contact's secret is used: as the input to the v2 key derivation, as the v1 key (never used, since the policy is `v2only`), and for the policy ID. Nothing else about the packet changes, so a packet protected by a pre-shared key can't be told apart from any other v2 packet.

HMAC-SHA256 keyed with a secret 256-bit key is a pseudorandom function whatever an attacker knows about the message, so `secret'` stays unknown to someone who has recovered `secret`. If the pre-shared key leaks instead, security is what it was without one: the X25519 secret still has to be found. The message keys are still AES-128 (AES-SIV with two 128-bit keys, see [crypto_v2.md](crypto_v2.md)), which NIST counts as its lowest post-quantum security category and CNSA 2.0 does not accept. Moving to AES-256 would need a new envelope version.

## Check value

```
check = SHA256("MeshCore PSK check" || psk)[0..3]
```

Shown as 8 hex characters. It lets two people confirm they entered the same key without reading 64 characters to each other. It guards against typos, not against an attacker.

## Policy

- Setting a key sets the policy for `secret'` to `v2only`. A lower policy is refused while the key is set.
- With a key set, packets made with the plain X25519 secret are not accepted from that contact, in v1 or v2. Otherwise someone who had broken X25519 could still forge messages from it.
- The policy stored for the plain X25519 secret is left alone, and applies again if the key is removed.

## Storage

Keys are stored in the encryption policy files (`/crypto_pa`, `/crypto_pb`), so they get the same alternating writes, checksum, read-back and sequence number as policies:

```
"MCPT" | version(1) = 2 | seq(4, LE) | count(2, LE) | count * (id(8) | policy(1))
       | psk_count(1) | psk_count * (pub_key(32) | psk(32)) | SHA256(all before)[0..7]
```

Version 2 is only written when there is at least one key. With none, the file is version 1, as before.

Prefs record how many keys the newest save held (`crypto_psks`), next to its sequence number (`crypto_seq`). If the newest save can't be loaded and it held keys, every chat contact without a loaded key has a random per-boot key mixed into its secret. Sending to a contact that used to have a key therefore never falls back to the plain X25519 secret. `set crypto.recover` ends this.

The keys are stored unencrypted, like the radio's private key.

## Test vector

Checked against Python's `hmac` and `hashlib` in `test/test_crypto_v2`. All values are hex.

```
secret    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
psk       a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
secret'   3eca88dcf0cbe033b9e84c22e717400fc4570f3b92aac6089ea948b8e3155cc8
check     649e26be
```

## Code

| Area | Files |
|---|---|
| Derivation and check value | `src/CryptoV2.cpp` (`mixPsk`, `pskCheck`) |
| Key table | `src/helpers/ContactPskTable.h` |
| Where the key is mixed in | `src/helpers/ContactInfo.h` (`secretMixer`) |
| Companion firmware: commands and storage | `examples/companion_radio/MyMesh.cpp`, `DataStore.cpp` |
| Tests | `pio test -e native_crypto` |
