# Blocking: plan

**Built 6 Dec 2026** (uncommitted; see "Where things stand" under "Building it"). The feature's doc is
[blocking.md](blocking.md). This file keeps the plan as written, then the decisions made while building it
("Decisions made while building") and what was tested and measured ("Results"). The plan text below was
written before the code; where they differ, the decisions and the code win.

Written 6 Dec 2026 so the work could be picked up cold, by someone who was not in the conversation.
"Building it" at the end says what to write, in what order, and how to check it.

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
- Flash for the code: 2 to 3 KB was the guess; built, it is about 12 KB (see Results). The tightest published build (AB Labs WisBlock NiceRF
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

**Where things stand (6 Dec 2026, evening).** Steps 1 to 5 are done, including the site editor, and
nothing is committed in either repo: the plan says to ask first, and a push to `beala/main` builds a release.
In MeshCore: `src/helpers/BlockList.*`, `examples/companion_radio/MyMeshBlock.cpp`, the hooks, the settings
field, `test/test_block`, `test/fuzz/fuzz_block.cpp`, `test/fuzz/check_companion_block.cpp`, `docs/blocking.md`,
a section in `docs/companion_cli.md`, and this file. The pointer to this plan in [ideas.md](ideas.md) was
removed (built ideas leave that file). In fluxcore-site (`~/workspace/fluxcore-flasher`): the Blocking tab in
`flasher/app/` and a Blocking section in `flasher/docs/index.html`. See "Decisions made while building" and
"Results" below for what changed from the plan and what was and wasn't tested.

**Was (morning, 6 Dec):** no code existed. This file and two sections of [ideas.md](ideas.md) were written the
same day, along with a new entry 40 in [issues.md](issues.md).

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

## Decisions made while building (6 Dec 2026)

Questions the plan left open, settled while writing the code (with the advisor where it mattered).

1. **The saved form in the settings.** A `block` section with `n` (rule count), `u` (bytes used) and the 256
   bytes as eight hex keys `r0`..`r7` of 32 bytes. The settings reader holds at most 127 characters of a value
   and refuses hex of the wrong length, so one 256-byte value can't work. Keys that are all zero aren't
   written, and with no rules the whole section is left out. The load check compares the walk with `n` and
   `u`, which catches a key missing from the middle (its rules would otherwise read as zeros). The packed
   format inside is the plan's, unchanged.
2. **Read over live settings.** `DataStore::loadPrefs` clears the rules before reading, because a clone copy
   reads a new settings file over the ones in use: keys missing from the new file must not leave old rules.
   `loadBlock()` runs the load check after every settings read (at start and after a clone copy).
3. **Saving.** A `block`/`unblock` command (console or `/` in a chat) doesn't save in its handler. It marks the
   rules changed and `MyMesh::loop()` saves the settings on its next pass, where the stack is shallow
   (issue 39). Measured on the T1: an ordinary settings save (`set tx 22`) leaves 288 to 304 B of loop
   stack; `block name zz` and `unblock 3` leave 616 B. The deepest paths together (long list pages, a several-radios
   `block key` reply, `/help` and `/block` typed in a channel, and their saves) left 584 B.
4. **`block test` on text with no `": "`:** tried as a name first (name and user rules), then msg rules on the
   whole text, so the site's "try it" box works for both. A received channel text with no `": "` still gets
   msg rules only, as planned.
5. **Escapes.** A `\` followed by anything but `*`, `?` or `\` is refused when a rule is added ("\ must be
   followed by *, ? or \"). The matcher still treats a lone `\` at the end as a literal `\`, so a damaged or
   copied rule can't make it misbehave. Bytes below 0x20 are refused in patterns, and the load check
   refuses them too, so a rule line in a reply can't hold a line break.
6. **Spaces.** Spaces at the start and end of a pattern are dropped (phones add them).
7. **Mentions.** The inside of `@[...]` ends at the first `]`; a mention with no `]` after it isn't one.
8. **Duplicates.** A rule is "already blocked" when kind, mention flag and data are the same (ASCII letters in
   either case). `user bob` and `name bob` are two rules. `/unblock <name>` removes the user rule for the name,
   else the name rule.
9. **Admins over the mesh** can run the block commands, like every other setting a remote admin can change.
10. **Direct messages:** only `onMessageRecv` is filtered. Signed messages (room server posts, decision 7)
    and CLI data replies are left alone.
11. **Adverts:** the new virtual is `BaseChatMesh::isAdvertBlocked(id, parser, existing)`, called right after
    the replay check. A replayed advert is dropped by that check first and isn't counted as a hit.
12. **Repaired direct messages:** the key comes from a contact with that name whose shared secret is already
    worked out and matches the one that read the message; no new key exchange is started for it. Without
    one, name rules alone, and none if any contact with that name is a favourite.
13. **A new command, `get block.known [start] [pattern]`** (not in the plan): the contacts and the adverts
    heard lately, each once, as `<14 hex of key> <c|h> <name>`, picked by a name pattern. The site needs
    contacts to offer, and reading them with the app's contacts frame would reset the contact iterator that
    the MeshCore app may be using on the other Bluetooth service. The T1 had 350 contacts, so the pattern
    matters: the site searches rather than paging through them all.
14. **List replies are one item per line**: `> <from>-<to> of <n>`, the items, then `next: <command> <n>` when
    there is more. Not the sensors pager's `> <total> <from> rec;rec`: names are stranger text and can hold
    `;` and `,`, but never a line break once shown.
15. **A page can hold fewer than three rules** when they are long key prefixes: a 31-byte prefix shows as 62
    hex digits. Name and msg rules (31 bytes at most) fit three or more.
16. **The tests for the settings round trip run in `native_cli`**, not `native`: `NodePrefs` needs the radio
    prefs, which need `target.h` from `test/cli_mocks`. `test/cli_mocks/Stream.h` now prints numbers the way
    Arduino's `Print` does (it printed nothing before), so a companion built on the PC reloads its settings;
    `fuzz_companion` gets that too.
17. **End-to-end check on the PC.** `test/fuzz/check_companion_block.cpp`: two real companions joined through
    the radio mock, run by `test/fuzz/run.sh` before the fuzzers (pass/fail, not a fuzzer). It covers what no
    free bench radio could send (see Results).
18. **Late changes.** `BlockList.cpp` is built for size (`-Os` by pragma; see Results). And two for safety: `List::add` itself refuses a pattern with a byte below 0x20 (not only the
    command parser), so no caller can store a rule that makes the whole set fail the load check. A pending
    block save also runs just before `checkReboot()`, so a rule added and a reboot handled in the same pass
    are saved first.
19. **The site.** It adds the `\` escapes for names, offers `user` or `name` with a "mentions too" tick, checks
    that rule n is still the same rule before `unblock n` (numbers move when one is removed), and says the
    firmware needs updating when `get block` is an unknown command.

## Results (6 Dec 2026)

**Tests.** `test/test_block` (39 tests, also under AddressSanitizer), 6 settings tests in
`test/test_companion_node_prefs`, the release set (`pio test -e native_asan -e native_kiss_modem
-e native_crypto -e native_entropy -e native_cli -e native_meshtastic -e native_wxsensor -e native_clone`)
and `test/fuzz/run.sh 60` all pass (727 native tests; 13 fuzzers and the end-to-end check, no findings).
`fuzz_block` ran 1.7 million inputs in its first 90 s with no finding. CI already runs `test/fuzz/run.sh`, so
`fuzz_block` and `check_companion_block` gate releases with no workflow change. All 10 CI targets build under
`-Werror`.

**A bug found on the way and fixed:** the channel `/help` text with the three block lines was 265 bytes (322
with `set dbg on`), copied into `checkConsole`'s 256-byte stack buffer. It is now sent as two messages, like
the direct-message `/help`; `check_companion_block` and a `fuzz_companion` seed run `/help` in a channel with
`dbg on` under AddressSanitizer.

**Size** (`pio run`, before → after this work):

| Build | Flash | RAM |
|---|---|---|
| MeshTracker_X1_companion_radio_ble | 615,260 → 627,108 (+11.8 KB) | 183,696 → 184,192 (+496 B) |
| Heltec_t1_companion_radio_usb | 589,756 → 602,124 (+12.4 KB) | 130,940 → 131,436 (+496 B) |
| ab_labs_wisblock_nicerf_LoRa2021F33-2G4_companion_radio_ble | 671,400 → 683,944 (+12.5 KB, 28.1 KB left of 712,704) | 184,364 → 184,860 (+496 B) |

The firmware is built with `-Ofast`, so `BlockList.cpp` starts with `#pragma GCC optimize("Os")`: that took
3.2 KB off (its object 13.8 → 9.9 KB). Nothing in it is speed-critical. Most of what is left is the command
parser, the reply builders and the `/` commands. Trimming further was left for the owner to decide: shorter
replies, or dropping `get block.known` or the `/block` name list, would each save a few hundred bytes to a
couple of KB.

**`check_companion_block`** (two companions on the PC), all 25 checks pass (`/help` in a channel included): an advert from someone new reaches
the app; a channel message reaches it and its sender is in `get block.seen`; after `block user bob` a message
from Bob doesn't, and `get block.last` names it; a mention `@[Bob]` from someone else is dropped and their next
message isn't; a msg rule drops only matching text; `/block Al` typed in a channel sends nothing and makes a
user rule that blocks; a direct message reaches the app, `block key <2 bytes>` picks the one contact, and the
next direct message is dropped but still acknowledged; an advert from the blocked key doesn't reach the app and
the contact keeps its old name; `/unblock` and `/block` typed in the direct message chat remove and add the key
rule; an advert with a blocked name doesn't reach the app; the rules are back after a restart.

**Bench (Heltec T1 USB companion "AlexT1", 910.525 MHz, receive only).** Flashed twice from this work.
- The console commands from USB: replies as documented; rules survive a reboot.
- Stack after the commands: see decision 3.
- Live adverts: with `block name *` for 4 minutes, 3 adverts were blocked (`get block.last`: an advert from
  N8/KC0NSS) and none reached the app; 1 advert push in the 4 minutes before. No channel message was heard in
  10 minutes, so channel and direct messages were tested only on the PC (above).
- The site's Blocking tab, run in Chromium against the T1 through a USB bridge standing in for Bluetooth:
  loads the rules, names heard and contacts; adds a msg rule, tries it, blocks a contact by key, removes both
  (the renumbering check passes); fits a 390-pixel phone screen; says to update old firmware.

**Not done.** A second MeshCore radio wasn't free (the other attached boards are an MLAT receiver whose
wiring can't run MeshCore radio, and an unidentified XIAO left alone), so these are still to do on hardware:
channel and direct messages from a blocked sender over the air, a third radio seeing them relayed, a clone
copy carrying the rules, `dmg on` with a damaged message from a blocked name, and the site over real
Bluetooth on a BLE build.
