# Blocking: plan

A plan, not a feature yet: nothing here is built. Written 6 Dec 2026 so the work can be picked up cold,
by someone who was not in the conversation. Every design question is answered (see "Decisions made");
"Building it" at the end says what to write, in what order, and how to check it.
When it is built, turn this into the feature's doc (`blocking.md`) and delete the plan parts.

## What it is

A companion hides channel messages, adverts and direct messages from people its owner has blocked. It
happens in the radio, so the MeshCore app and the radio's own screen both stop seeing them, with no app
changes. Nothing about forwarding changes: a blocked packet is still relayed and still counts as seen.

Names are free to change, so a name rule is easy to dodge. That is accepted. A key rule is not dodged by a
rename, but only adverts and direct messages carry a key.

Companions only. Repeaters, room servers and sensors are not touched.

## Rules

| Rule | Matches | Applies to |
|---|---|---|
| `user <pattern>` | the sender's name, and any channel message containing `@[name]` | channel messages, adverts, direct messages |
| `name <pattern>` | the sender's name only | channel messages, adverts, direct messages |
| `msg <pattern>` | the text after the name | channel messages |
| `key <hex prefix>` | one radio's public key | adverts, direct messages |
| `key <hex prefix>*` | every key starting with the prefix | adverts, direct messages |

A channel message carries no key, only text of the form `name: message` (`BaseChatMesh::sendGroupMessage`
writes it that way). The name is whatever comes before the first `": "`. A text with no `": "` has no name,
and only `msg` rules are tried on it, against the whole text.

**Patterns** are wildcards, not regular expressions:

- `*` matches any run of bytes, including none. `?` matches one byte.
- `\*`, `\?` and `\\` match those characters themselves.
- ASCII letters match in either case. Other bytes must match exactly.
- The pattern must match the whole name or the whole text, so a phrase is written `*buy crypto*`.
- `?` is one byte, so a name with an emoji or an accent needs `*`.

Regular expressions were turned down: several KB of flash, and they run on what strangers send, where a
bad pattern can stall the radio. The matcher must be a loop with one remembered restart point (no
recursion), so its work is bounded by pattern length times text length. There is no matcher in the tree
to reuse (checked: `RegionMap` and `CommonCLI` only treat `*` as a literal name).

**A key rule blocks exactly one radio** unless it ends in `*`. Any prefix can be typed, as long as it picks
out one radio among those this radio knows: its contacts and the adverts heard lately (`advert_paths`).

- One match: the rule is stored as the first 7 bytes of that radio's key, whatever length was typed, so
  a radio met later can't fall under it by sharing a short prefix. The reply names the radio blocked.
  (7 because `advert_paths` keeps 7 bytes of a key for a radio that isn't a contact.)
- Several matches: refused, and the reply lists them so a longer prefix can be typed.
- No match: refused, unless at least 7 bytes were typed (a key copied from somewhere else).
- Ending in `*`: stored as typed and blocks every key that starts with it. The reply says how many known
  radios it catches now.

**The saved form.** Rules sit one after another in the 256-byte buffer; the unused rest is zero. Each is
a head byte, then the data:

| Bits of the head byte | Meaning |
|---|---|
| 0 to 4 | length of the data, 1 to 31 |
| 5 and 6 | kind: 0 name, 1 msg, 2 key |
| 7 | name: also catch mentions (a `user` rule). key: a prefix rule (written with `*`). msg: must be 0 |

A head byte of 0 ends the list. This is a saved format: don't change it without a version step.

- A name or msg rule's data is the pattern as typed, escapes included.
- A key rule's data is key bytes. For a one-radio rule it is exactly 7 bytes: the first 7 of the matched
  radio's key, or the first 7 of what was typed when nothing known matched and 7 or more were typed.
- A prefix rule (`*`) holds what was typed, 1 to 31 bytes. A full 32-byte key with a `*` is refused:
  that is one radio, so it is written without the `*`.

**A `user` rule** is a name rule with a mention bit set. With it, the radio also drops a channel message whose
text contains `@[`, then something the pattern matches, then `]`. It only catches that exact form: "Bob"
or "@bob" typed by hand gets through unless a looser `msg` rule is added.

## Decisions made (6 Dec 2026)

1. **A contact already in the list matches a rule:** it is frozen. Its adverts are dropped, so its name,
   location and path stop updating; it is not deleted. Favourites are never caught by a name rule (a key
   rule still catches them). That exemption is for adverts and direct messages, where the key says who
   it is. A channel message has no key, so its name is never compared with the favourites: anyone could
   take a favourite's name to get past a block.
2. **Direct messages** are blocked by key rules and by name rules, against the contact's stored name. A
   blocked stranger never becomes a contact, so this only silences people already in the list.
3. **Name rules apply to every advert type:** chat, repeater, room, sensor. Blocking a repeater's advert
   only hides it from the list; packets still route through it.
4. **The radio keeps a short list of recent channel senders** so an editor can offer them to block.
5. **Rules are saved in the settings (prefs), not a file of their own.** Clone copy carries a fixed set of
   files (settings, contacts, channels, encryption: `fileName()` in `MyMeshClone.cpp`), so rules in the
   settings move to a new radio with no change to the clone protocol.
6. **The Meshtastic channel is left out.** It may be removed.
7. **Room server posts are left out.** A post carries a 4-byte piece of the author's key and no name. A
   key rule could match that later.
8. **Order:** the firmware and its commands first, tested from the console; the site editor second.
9. **`/block` typed in a chat** is supported (see Commands).
10. **A blocked contact's direct message is still acknowledged.** Whoever minds deletes the contact: a
    radio with no contact entry can't read the message or acknowledge it, and the block stops the
    contact coming back with the next advert.
11. **A key rule blocks exactly one radio** unless it is written with a `*` (see Rules).
12. **Command names** as listed under Commands, and `/block` in a chat as described there.
13. **Repaired damaged messages are filtered too** (the Damaged channel, `dmg on`).

Also settled: blocked messages are dropped, not kept hidden, so unblocking brings nothing back.

## Where it goes in the code

- **Channel messages:** the top of `MyMesh::onChannelMessageRecv` (`examples/companion_radio/MyMesh.cpp`),
  before `addToOfflineQueue`, the `PUSH_CODE_MSG_WAITING` push and `_listener`. The callback returns
  nothing, so it cannot change forwarding. This is also where a sender's name goes into the recent list
  (only when the message was not blocked).
- **Adverts:** a new virtual in `BaseChatMesh`, called in `BaseChatMesh::onAdvertRecv` right after the
  parse and the replay check, default "not blocked". `onDiscoveredContact` is too late: by then the slot
  is taken and the advert saved. The check must also come before the three "not added" branches, which
  still push `PUSH_CODE_NEW_ADVERT` to the app and fill `advert_paths`. It needs the key, the name, the
  type, and whether the sender is a favourite contact.
- **Direct messages:** the top of `MyMesh::onMessageRecv`, before `queueMessage`. Not inside
  `queueMessage`: the radio's own replies to `/` commands reach a direct-message chat through it
  (`postPart`), and a check there would swallow the answer to `/block` typed in that chat. The ACK
  still goes out (decision 10): `BaseChatMesh::onPeerDataRecv` sends it itself after calling
  `onMessageRecv`, whatever the companion did with the text, so nothing has to be done for that.
- **Repaired messages (`dmg on`):** in `MyMesh::damagedPost` (`MyMeshDamaged.cpp`), before it builds
  the text for the Damaged channel. It already has the sender and the rest of the message as separate
  strings, so no name has to be split off again.
  - A repaired channel message: the same check as a normal one (name, mention and msg rules).
  - A repaired direct message: name rules against the sender's name, and key rules if the code there
    has the contact at hand (favourites exempt from name rules, as in decision 1).
  - When the name was lost in the damage (the `▒▒▒▒` placeholder), only msg rules apply.
  - A repaired text can have holes, so a pattern may not match what the whole message would have
    matched. That is accepted.
  - A blocked repaired message is not counted in `_dmg_shown`, and its sender doesn't go into the
    recent-sender list (nor does any repaired sender: the name may be damaged).
  - Not filtered: the other kind of Damaged post, the note about a packet that could not be read
    ("from A to B", built from 1-byte IDs near `pushChannelText` at about line 199). Those names are
    guesses from one byte, not something a name rule can be held to.
- **Left alone:** the other texts the radio itself posts into a channel through `pushChannelText`
  (aircraft, weather, meters, Meshtastic, command replies). They don't pass through
  `onChannelMessageRecv` and are not filtered.

## Buffers: the rules for this code

The owner asked for this by name: no reply, copy or parse in this feature may run past its buffer, and
every copy uses a length known to be safe. The matcher and the lists handle bytes that strangers choose.

**Replies.** `handleCommand(command, ts, char* reply)` is given no size, and its callers' buffers differ:

| Caller | Buffer | Room for the reply |
|---|---|---|
| A command from the app (`CMD_RUN_CLI_COMMAND`) | `reply_buf[166]` | 163 after the 3-byte `xx|` prefix that `handleCommand` may echo |
| A command over the mesh from an admin contact (`BaseChatMesh::onPeerDataRecv`) | `temp[169]`, reply at `&temp[5]` | 164, less the prefix |
| The Radio console and `/` commands in a chat (`checkConsole`) | `reply[256]` | 256 |

The existing convention is `const int cap = 160` (see `uptime` in `MyMesh.cpp`). Use it everywhere here,
`/` commands included:

- Define one constant (for example `BLOCK_REPLY_CAP 160`) and write every reply with `snprintf(reply,
  BLOCK_REPLY_CAP, ...)`. No `sprintf`, `strcpy` or `strcat` into `reply` with anything that isn't a
  fixed text.
- `snprintf` returns the length it wanted, not what it wrote. When appending (`n += snprintf(&reply[n],
  cap - n, ...)`), stop as soon as `n >= cap`; never let `cap - n` go negative.
- Lists (`get block.list`, `get block.seen`) add a line only if the whole line fits in what is left,
  otherwise they stop and the reply says where to carry on (`get block.list <next>`). A line is never
  cut in the middle. Worst case a rule line is about 45 bytes, so a page is at least three rules.
- A reply longer than 140 bytes typed in a chat is split by `postToChat`; that is already handled.

**Text from strangers shown in replies** (a sender's name in `get block.seen` and `get block.last`, a
pattern echoed back):

- Copy with an explicit length, at most 31 bytes, and terminate.
- A cut must not land inside a UTF-8 character (step back while the byte is `10xxxxxx`, as `postToChat`
  does), and bytes below 0x20 are replaced, so a name can't put a line break into a reply the site app
  parses by line.

**Input.**

- A pattern longer than 31 bytes is refused with an error, not shortened: a shortened rule blocks
  someone else. The same for `/block <name>` when the name with its escapes is over 31 bytes.
- A key prefix: hex digits only, an even count, at most 64. Anything else is refused.
- Adding a rule checks the bytes left in the 256 and the rule count before writing anything.
- Commands arrive NUL-terminated in buffers of `MAX_FRAME_SIZE + 1` (177) bytes; parse within that.

**The matcher** takes (pointer, length) pairs for both the pattern and the text. Patterns in the packed
buffer are not NUL-terminated, so no `strlen`, `strcmp` or `strstr` on them. A channel text is a C string
of at most `MAX_TEXT_LEN` (160) bytes; take its length once and pass it down. Splitting the name off
is a bounded search for `": "` in that length. No recursion.

**Rules read back from the settings are checked before use.** The saved bytes can be damaged, or come by
clone copy from a different version. Walk the buffer once at load: every kind known, every length at
most 31 and inside the buffer, the total at most 256, the count at most 40. If anything is off, start
with no rules and say so in `get block`. Nothing later may trust a length byte that this walk has not
passed.

**The recent-sender ring and the "last blocked" entry** are written with lengths clamped to their room.

**Reply texts are built in `BlockList`, not in `MyMesh`.** Each reply that carries rule or name data
(the list page, the seen page, last blocked, the test answer, "Removed: ...") is a function taking
`(char* out, size_t cap)`, so the unit tests can call it without the companion around it.
`handleBlockCommand` only parses the command and passes `reply` and the cap.

**What the tests must show** (see "Tests and release gates"): the reply tests call each of those with a
buffer of exactly the cap, allocated on the heap so one byte past it is caught, under
AddressSanitizer, with the store full of 31-byte patterns and the recent list full of 31-byte names. `reply_buf` is a member of `MyMesh`, and an
overrun that stays inside the object is invisible to AddressSanitizer; `fuzz_companion` checks stored
strings for their terminators after every frame for that reason. Put the new buffers in that check.

The example to avoid is `get crypto`, issue 40 in [issues.md](issues.md): a list built with unbounded
`sprintf` whose last entry and tail can run about 12 bytes past `reply_buf`.

## Memory

The first sketch used 32 fixed slots of 32 bytes and came to about 1.7 KB with the lists. The packed
layout:

| Part | RAM | How |
|---|---|---|
| Rules | 256 B | One packed buffer: a byte of kind, flags and length, then the pattern's own bytes |
| Recent senders | 128 B | A packed ring of names, about 10 typical ones |
| Hit counts, last blocked | about 75 B | One byte a rule, stopping at 255; one "last blocked" entry (rule number, name) |
| Total | about 460 B | Held all the time, like every feature (see "RAM held by features that aren't running" in [ideas.md](ideas.md)) |

- The limit is the 256 bytes, not a count: `name Bob` with mentions is 4 bytes, a key rule 8 (7 bytes of
  key), so about 25 to 40 typical rules. A pattern is at most 31 bytes. With one byte a rule for hits,
  cap the count too (40).
- Saved: the same packed bytes, in the settings. Written only when a rule is added or removed. Hit counts
  and the recent list are RAM only and start again at a restart.
- Flash for the code: 2 to 3 KB is a guess. The tightest published build (AB Labs WisBlock NiceRF
  companion) had 44 KB free on 3 Dec.
- RAM on the X1 Bluetooth companion, 6 Dec: 183.7 KB of 232 KB fixed, 49.6 KB left for the heap.

Things to check when saving in the settings:

- How a 256-byte binary field goes through `ConfigSerializer` (`find_allow` in `CompanionNodePrefs.h` is
  the nearest example: fixed binary records, unused ones skipped on write).
- Issue 39 in [issues.md](issues.md): a settings save from the command line left about 130 bytes of loop
  stack on the X1. A bigger settings file must not make that worse; read `uptime` after a `block` command.

## Commands

In the companion's console (the Radio console in the app, USB, or the site app):

```
block user <pattern>        block a name, and @[name] mentions of it
block name <pattern>        block the name only
block msg <pattern>         block messages whose text matches
block key <hex prefix>      block the one known radio whose key starts with this
block key <hex prefix>*     block every key starting with this
block test <text>           which rule would catch this name or "name: message", if any
unblock <n>                 remove rule n
unblock all                 remove every rule
get block                   rule count, bytes used of 256, total hits
get block.list [start]      numbered rules with hit counts, a page at a time
get block.seen              names heard on channels lately
get block.last              the last thing blocked, and by which rule
```

- The names follow the other features: reading is `get x.y`, actions are bare verbs.
- Removing a rule renumbers the ones after it, so the reply names what went ("Removed: name Bob"), and
  the site editor reads the list again after each removal.
- Replies must be easy for the site app to parse, and lists must page: a console reply is one frame
  (`reply_buf` is 166 bytes). The sensors lists in the site app already read "through one pager"; follow
  that shape.
- `block test` exists so the site editor never carries its own copy of the matcher.

**In a chat in the MeshCore app.** The firmware already runs `/` commands typed into a chat
(`MyMesh::handleSlashCommand`: nothing is sent, the reply shows in that chat only), so blocking works
from inside the app:

```
In a channel:
/block <name>        block that name, and @[name] mentions of it
/block               list the names heard lately, to copy from
/unblock <name>      remove the rule for that name

In a direct message:
/block               block this contact by key (exactly one radio)
/unblock             remove that rule
```

- The name is taken as typed, with `*`, `?` and `\` escaped, so `/block` can't add a wildcard by
  accident. Wildcard rules are made in the console or the site editor.
- `checkConsole` turns the whole of a `/` command typed in a chat to lower case before
  `handleSlashCommand` sees it, so `/block Bob` arrives as `block bob`. That is harmless here, since
  ASCII letters match in either case: the rule is stored as `bob` and still catches `Bob`. So that it
  never matters which way a rule was made, `/unblock <name>` and any other "is there already a rule for
  this" check compare ASCII letters without case, and adding a rule that already exists (compared the
  same way) answers "already blocked" and adds nothing. Console commands are lowercased only up to the
  first space.
- Each command goes into that chat's `/help`.
- `/block <name>` makes the same rule as `block user`.

## The site editor (second step)

A Blocking tab in the fluxcore app (`flasher/app/` in the fluxcore-site repo), which already drives the
radio with console commands over Bluetooth.

- **People:** recent senders (`get block.seen`) and contacts, each with a Block button and a "mentions too"
  tick (`block user` or `block name`). The app adds the `\` escapes for a name containing `*`, `?` or `\`.
- **Rules:** every rule with its hit count and a delete button.
- **Last blocked:** from `get block.last`, with a button to remove the rule that caught it.
- **Custom rule:** a pattern box with a "try it" field beside it, answered by `block test`.

The site app must not fetch channel messages to find names: that would take them out of the queue the
MeshCore app reads. That is why the radio keeps the recent-sender list.

## Tests and release gates

- Unit tests for the matcher and the rule store, in the style of `test/test_freqprint` and the others:
  wildcards, escapes, case, the mention form, a full buffer, a longest pattern, delete from the middle,
  a damaged saved buffer (every way the load check can fail), and key rules (one match, several, none,
  the `*` form).
- Reply tests as described under "Buffers": every reply into a buffer of exactly the cap with the store
  and the recent list full of the longest entries, and names holding line breaks, control bytes and a
  multi-byte character at the cut.
- A fuzz target (`test/fuzz/fuzz_block.cpp`, added to `build.sh` and `run.sh`): random patterns against
  random text, and random command lines. The matcher reads what strangers send.
- `fuzz_companion` feeds frames from the app into the real companion, so it reaches the `block`
  commands and `/block` (add the words to `test/fuzz/cli.dict`), but not the checks on received
  packets: it sends nothing from the radio side. `fuzz_cli` is the repeater's CLI and doesn't reach
  this at all. `fuzz_block` is the cover for bytes strangers send.
- A settings round trip in `test/test_companion_node_prefs`: rules survive save and load, and an old
  settings file with no rules loads as "no rules".
- Bench: two radios on 908 MHz. Send channel messages, adverts and direct messages from a blocked name
  and from a blocked key and see that none reach the app or the screen, while a third radio still gets
  them relayed. Then a clone copy to see the rules arrive. With `dmg on`, a damaged message from a
  blocked name must not show in the Damaged channel (the feature is described in
  [damaged_packets.md](damaged_packets.md); the scripts that made damaged packets on the bench are in
  `~/workspace/damaged-rx`).

## Docs to write when built

- `docs/blocking.md` from this plan, and a section in `docs/companion_cli.md`.
- The fluxcore site's feature docs and the app's tab.

## Building it

**Where things stand (6 Dec 2026).** No code exists. This file and two sections of [ideas.md](ideas.md)
(a pointer to this plan, and "RAM held by features that aren't running") were written the same day, along with
a new entry 40 in [issues.md](issues.md). All three were left uncommitted: the owner had not said to
commit. Ask before committing or pushing; a push to `beala/main` builds a release. Work on `beala/main`.

**Step 1: the matcher and rule store, with no firmware around them.**

- New `src/helpers/BlockList.h` and `.cpp`, plain C++ with no Arduino or mesh includes, like
  `src/helpers/FreqPrint.*`. It holds the 256-byte packed buffer and offers: check and load a saved
  buffer, add a rule, remove rule n, clear, walk the rules, the wildcard match, "is this channel text
  blocked" (splits the name, tries name, mention and msg rules), "is this name blocked", "is this key
  blocked", and the hit counts.
- `test/test_block/test_block.cpp` (googletest). Add `+<../src/helpers/BlockList.cpp>` to
  `build_src_filter` of `[env:native]` in `platformio.ini`; `native_asan` extends it.
  Run: `pio test -e native -f test_block` and `pio test -e native_asan -f test_block`.
- `test/fuzz/fuzz_block.cpp`, built in `test/fuzz/build.sh` and run in `test/fuzz/run.sh` the way
  `fuzz_geo` or `fuzz_damaged` are. Three inputs from the fuzzer's bytes: a saved buffer to load, a
  pattern against a text, and a run of add/remove calls.

**Step 2: the settings.**

- A 256-byte field in `NodePrefs` (`src/helpers/CompanionNodePrefs.h`) and its entry in a serializer
  section; `find_allow` and `FindPrefs` in that file are the nearest example of binary data in the
  settings. Find out first how large one binary `def()` value may be; split the buffer over several keys
  if there is a limit, and write nothing when there are no rules.
- A round trip in `test/test_companion_node_prefs` (it runs in `[env:native]`).

**Step 3: the companion.**

- New `examples/companion_radio/MyMeshBlock.cpp` for the commands and checks, with its declarations in
  `MyMesh.h` beside the other features (see how `MyMeshFind.cpp` and `handleFindCommand` are laid out).
  The recent-sender ring, hit counts and "last blocked" are members of `MyMesh`.
- Hooks, as listed under "Where it goes in the code": `onChannelMessageRecv`, a new virtual called from
  `BaseChatMesh::onAdvertRecv`, `onMessageRecv`, and `damagedPost`.
- `handleBlockCommand(command, reply)` called from `MyMesh::handleCommand` next to
  `handleFindCommand`. `/block` and `/unblock` in `MyMesh::handleSlashCommand`, for a channel and for a
  direct message, with a line each in the two `/help` texts.
- A favourite is `ContactInfo::isFav()`. A contact's key is `id.pub_key`; `advert_paths[i].pubkey_prefix`
  has 7 bytes for radios heard but not added.
- This is not an LR2021-only feature: it goes in every companion build, not behind `USE_LR2021`.
- `fuzz_companion` drives the real companion with app frames, using the dictionary
  `test/fuzz/cli.dict`: add the `block` words, and add the new stored strings to its terminator check.

**Step 4: check and measure.**

- `pio test -e native_asan -e native_kiss_modem -e native_crypto -e native_entropy -e native_cli
  -e native_meshtastic -e native_wxsensor -e native_clone`, then `test/fuzz/run.sh 60`. These are what
  the release workflow runs (`.github/workflows/custom-builds.yml`); they must pass before a push,
  because a push to `beala/main` releases.
- The builds use `-Wall -Werror`. Build at least `MeshTracker_X1_companion_radio_ble`, one SX1262
  companion (`Heltec_t1_companion_radio_usb`) and the tightest one
  (`ab_labs_wisblock_nicerf_LoRa2021F33-2G4_companion_radio_ble`), and note flash and RAM before and
  after with `arm-none-eabi-size`.
- Bench, as under "Tests and release gates". Read `uptime` after a `block` command for the stack left
  (issue 39).

**Step 5: docs,** as under "Docs to write when built". Then the site editor, in the fluxcore-site repo.
