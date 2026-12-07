# Blocking

A companion can hide people. Block a name, a phrase or a radio, and its channel messages, adverts and
direct messages stop reaching the MeshCore app and the radio's own screen. It happens in the radio, so
it works with any app and needs no app changes.

Your radio still relays what it blocks: blocking hides things from you, not from the mesh.

Companions only (every companion build, LR2021 or not). Repeaters, room servers and sensors are not
touched.

## Blocking from a chat in the app

Type these into a chat. Nothing is sent: the radio answers in that chat.

In a **channel**:

```
/block               the names heard on channels lately, to copy from
/block <name>        hide that name, and messages that mention it as @[name]
/unblock <name>      show that name again
```

In a **direct message** with a contact:

```
/block               hide this contact (by its key: only this one radio)
/unblock             show it again
```

`/block <name>` takes the name exactly as typed: `*`, `?` and `\` in it are just characters there.
Case doesn't matter for ASCII letters, so `/block bob` also hides "Bob".

A contact blocked in a direct message stays in your contacts, frozen: its adverts are dropped, so its
name, location and route stop updating. Its messages are still acknowledged, so the sender sees them
as delivered. To stop that too, delete the contact: the block keeps it from coming back with its next
advert.

## Blocking from the console

In the Radio console in the app, over USB, or from the [fluxcore app](https://fluxcore.party)'s Blocking tab:

```
block user <pattern>        a name, and @[name] mentions of it
block name <pattern>        a name only
block msg <pattern>         messages whose text matches
block key <hex>             the one known radio whose key starts with this
block key <hex>*            every radio whose key starts with this
block test <text>           which rule would catch this name or "name: message"
unblock <n>                 remove rule n
unblock all                 remove every rule
get block                   rule count, bytes used of 256, total hits
get block.list [start]      the rules with their numbers and hit counts, a page at a time
get block.seen [start]      names heard on channels lately, newest first
get block.known [start] [pattern]
                            contacts and radios heard lately, each once, with 7 bytes of key;
                            a pattern picks them by name, eg. get block.known 1 *bob*
get block.last              the last thing blocked, and the rule that caught it
```

Removing a rule renumbers the rules after it; the reply says which rule went.

## What each rule catches

| Rule | Matches | Hides |
|---|---|---|
| `user <pattern>` | the sender's name, and `@[name]` in a channel message | channel messages, adverts, direct messages |
| `name <pattern>` | the sender's name | channel messages, adverts, direct messages |
| `msg <pattern>` | the text after the name | channel messages |
| `key <hex>` | one radio's key | adverts, direct messages |
| `key <hex>*` | every key that starts with it | adverts, direct messages |

- A **channel message** is just text, `name: message`. The name is what comes before the first `": "`.
  It carries no key, so key rules can't catch it, and anyone can type any name. A name rule is easy to
  dodge by changing name; that is accepted.
- An **advert** or a **direct message** carries the sender's key. A key rule can't be dodged by a
  rename.
- Name rules apply to every advert type: chat, repeater, room, sensor. Blocking a repeater's advert
  only hides it from your list; packets still go through it.
- **Favourites** are never caught by a name rule in an advert or direct message (a key rule still
  catches them). In a channel message there is no key to tell a favourite from someone using its name,
  so there they get no exemption.
- A direct message from someone who isn't a contact can't be read anyway, so name rules on direct
  messages only matter for contacts you have.
- **Damaged messages** (`dmg on`, see [Damaged packets](damaged_packets.md)) are filtered the same way.
  A repaired text can have holes, so a pattern may miss it. When the name was lost in the damage, only
  `msg` rules apply.
- Not filtered: room server posts, the Meshtastic channel, and what the radio posts itself (weather,
  aircraft, meters, command replies).

Blocked messages are dropped, not kept hidden: unblocking brings nothing back.

## Patterns

- `*` matches any run of characters, including none. `?` matches one byte.
- `\*`, `\?` and `\\` match those characters themselves. A `\` before anything else is refused.
- ASCII letters match in either case.
- The pattern must match the whole name or the whole text. A phrase anywhere in a message is
  `*buy crypto*`.
- `?` is one byte, so a name with an emoji or an accent needs `*` there.
- At most 31 bytes. Spaces at the start and end are dropped (phones add them).

Examples: `block user bob` (Bob and @[Bob]), `block name *bot` (any name ending in "bot"),
`block msg *buy crypto*`.

## Key rules

`block key a1b2` blocks **exactly one radio**: the one among those this radio knows (its contacts and
the adverts heard lately) whose key starts with `a1b2`.

- One matches: the rule keeps the first 7 bytes of its key, whatever you typed, so a radio met later
  can't fall under it by sharing a short prefix. The reply names it.
- Several match: refused, and the reply lists them, so you can type more of the key.
- None match: refused, unless you typed at least 7 bytes (14 hex digits): then it is stored as typed,
  for a radio not heard yet.

`block key a1b2*` blocks **every** key starting with `a1b2`, now and later. The reply says how many
known radios it catches now.

## Limits

The rules share 256 bytes, at most 40 rules. A name rule takes its pattern's length plus one byte
(`user bob` is 4 bytes), a key rule 8. That is roughly 25 to 40 rules.

Rules are saved in the settings, so they survive a restart and go along when the radio is copied
(`clone`). Hit counts, the last-blocked entry and the recent names are kept in memory only and start
again at a restart.

If the saved rules are ever damaged (or come from a firmware that wrote them differently), the radio
starts with no rules and `get block` says so.

## Replies

Replies are written to be read by people and by the fluxcore app, one line per item:

```
> get block
> 3 rules, 22 of 256 bytes, 5 hits

> get block.list
> 1-3 of 3
1 4 user bob*
2 0 name eve
3 1 msg *buy crypto*

> get block.seen
> 1-2 of 2, newest first
Hilltop Hank
Bob

> get block.known 1 *hill*
> 1-2 of 2
88a11020304050 c Hilltop
7a3c0102030405 h Hill Repeater

> get block.last
> 1 user bob*
channel: Bobby

> block test Bob: hi
> 1 user bob*
```

A rule line is `<number> <hits> <kind> <pattern>`; hits stop counting at 255. A known radio is
`<14 hex digits of key> <c contact | h heard> <name>`. `block test` and the first line of
`get block.last` name a rule as `<number> <kind> <pattern>`. A list longer than one
reply ends with `next: get block.list <n>`. A name shown in a reply has control characters replaced
by `?` and is cut at 31 bytes, never inside a character.

## How it is built

- `src/helpers/BlockList.*`: the matcher, the rule store, the recent names and every reply text, in
  plain C++ (unit tests in `test/test_block`, fuzzer `test/fuzz/fuzz_block.cpp`).
- `examples/companion_radio/MyMeshBlock.cpp`: the hooks and commands. The checks sit where the radio
  hands a message to the app (`onChannelMessageRecv`, `onMessageRecv`, `damagedPost`) and, for adverts,
  in `BaseChatMesh::onAdvertRecv` right after the replay check, before a contact is added, updated or
  announced. Each runs after the packet has already been forwarded.
- The matcher is a loop with one remembered restart point: its work is bounded by pattern length times
  text length, whatever a stranger sends.
- The saved form, the decisions behind it and the bench results are in [the plan](blocking_plan.md).
