// Blocking, end to end in the real companion firmware (examples/companion_radio) on a PC: two companions,
// a sender and a receiver, joined through the radio mock (test/companion_mocks). The sender's app sends
// adverts, channel messages and direct messages; the test checks what reaches the receiver's app (its
// message queue and its pushes) with and without rules, and that a blocked direct message is still
// acknowledged. Not a fuzzer: a pass/fail program built by build.sh and run by run.sh.
//
//   .pio/fuzz/check_companion_block      # prints each check, exits 1 if any fails
#include "companion_pair.h"

int main() {
  rtc_clock.setCurrentTime(1700000000);
  g_mock_millis = 1000;
  Node a(11), b(22);   // a: the sender, "Bob"; b: the receiver, whose app is checked
  try {
    a.start();
    b.start();
    a.cli("set name Bob");
    b.cli("set name Rx");

    // meet: each hears the other's advert and adds a contact
    advert(a);
    air(a, b);
    check(b.pushed(0x8A) || b.pushed(0x80), "an advert from someone new reaches the app");
    advert(b);
    air(b, a);
    check(starts(b.cli("get block.known 1 bob"), "> 1-1 of 1\n" + a.keyHex(7) + " c Bob"), "get block.known lists the contact",
          b.cli("get block.known 1 bob"));

    // channel messages
    a.frame(channelMsg("hello"));
    air(a, b);
    auto got = b.sync();
    check(has(got, "c:Bob: hello"), "a channel message reaches the app");
    check(starts(b.cli("get block.seen"), "> 1-1 of 1, newest first\nBob"), "its sender is in get block.seen");

    check(starts(b.cli("block user bob"), "OK - rule 1: user bob"), "block user bob");
    a.frame(channelMsg("hi again"));
    air(a, b);
    got = b.sync();
    check(got.empty(), "a channel message from a blocked name doesn't");
    check(b.cli("get block.last") == "> 1 user bob\nchannel: Bob", "get block.last says what and by which rule", b.cli("get block.last"));

    a.cli("set name Al");
    a.frame(channelMsg("hey @[Bob] look"));
    air(a, b);
    a.frame(channelMsg("hey all"));
    air(a, b);
    got = b.sync();
    check(!has(got, "@[Bob]") && has(got, "c:Al: hey all"), "a mention is blocked, the next message isn't");

    b.cli("unblock all");
    b.cli("block msg *crypto*");
    a.frame(channelMsg("buy crypto now"));
    air(a, b);
    a.frame(channelMsg("fine"));
    air(a, b);
    got = b.sync();
    check(!has(got, "crypto") && has(got, "c:Al: fine"), "a msg rule drops matching text only");

    // '/block <name>' typed in the channel: nothing goes out, the rule is made
    b.cli("unblock all");
    radio_driver.sent.clear();
    {
      std::vector<uint8_t> f = channelMsg("/block Al");
      b.frame(f);
      b.run(80);   // checkConsole runs it after a short wait
    }
    check(radio_driver.sent.empty(), "/block in a channel sends nothing");
    b.cli("set dbg on");   // the longest /help, with the test command line
    b.frame(channelMsg("/help"));
    b.run(80);
    got = b.sync();
    check(has(got, "/unblock <name>") && has(got, "/crypto legacy"), "/help in a channel lists the block commands");
    b.cli("set dbg off");
    check(starts(b.cli("get block.list"), "> 1-1 of 1\n1 0 user al"), "/block Al made a user rule", b.cli("get block.list"));
    b.sync();   // the radio's own reply in the channel
    a.frame(channelMsg("still here?"));
    air(a, b);
    check(b.sync().empty(), "and it blocks");
    b.cli("unblock all");

    // a name with an emoji, blocked from the channel as it was heard
    a.cli("set name Hank 🐟");
    a.frame(channelMsg("hi"));
    air(a, b);
    check(has(b.sync(), "c:Hank 🐟: hi"), "a name with an emoji reaches the app");
    check(starts(b.cli("get block.seen"), "> 1-3 of 3, newest first\nHank 🐟"), "and is in get block.seen", b.cli("get block.seen"));
    b.frame(channelMsg("/block Hank 🐟"));
    b.run(80);
    b.sync();   // the radio's own reply
    check(starts(b.cli("get block.list"), "> 1-1 of 1\n1 0 user hank 🐟"), "/block <name with an emoji> made a rule", b.cli("get block.list"));
    a.frame(channelMsg("again"));
    air(a, b);
    check(b.sync().empty(), "and it blocks the emoji name");
    a.cli("set name Hank 🐠");
    a.frame(channelMsg("other fish"));
    air(a, b);
    check(has(b.sync(), "c:Hank 🐠: other fish"), "a different emoji isn't caught");
    b.cli("unblock all");

    // direct messages
    a.cli("set name Bob");
    advert(a);   // its contact on b learns the name again
    air(a, b);
    a.frame(directMsg(b, "dm one"));
    air(a, b);
    got = b.sync();
    check(has(got, "d:dm one"), "a direct message reaches the app");

    std::string r = b.cli("block key " + a.keyHex(2));
    check(r == "OK - rule 1: key " + a.keyHex(7) + " (Bob)", "block key <short prefix> picks the one contact", r);
    radio_driver.sent.clear();
    a.frame(directMsg(b, "dm two"));
    a.run();
    std::vector<std::vector<uint8_t>> pkts = radio_driver.sent;
    radio_driver.sent.clear();
    for (auto& p : pkts) radio_driver.rx.push_back(p);
    b.run();
    check(sentAck(), "a blocked direct message is still acknowledged");
    radio_driver.sent.clear();
    got = b.sync();
    check(got.empty(), "a blocked direct message doesn't reach the app");

    // an advert from the blocked key: no push, the contact isn't updated
    a.cli("set name Bobby");
    advert(a);
    air(a, b);
    check(!b.pushed(0x80) && !b.pushed(0x8A), "an advert from a blocked key doesn't reach the app");
    check(starts(b.cli("get block.known 1 bob*"), "> 1-1 of 1\n" + a.keyHex(7) + " c Bob\n") ||
          b.cli("get block.known 1 bob*") == "> 1-1 of 1\n" + a.keyHex(7) + " c Bob",
          "the contact is frozen under its old name", b.cli("get block.known 1 bob*"));
    check(b.cli("get block.last") == "> 1 key " + a.keyHex(7) + "\nadvert: Bobby", "get block.last: the advert", b.cli("get block.last"));

    // '/unblock' and '/block' typed in the direct message chat
    {
      std::vector<uint8_t> f = directMsg(a, "/unblock");
      b.frame(f);
      b.run(80);
    }
    check(b.cli("get block") == "> 0 rules, 0 of 256 bytes, 0 hits", "/unblock in the DM removed the key rule", b.cli("get block"));
    b.sync();
    {
      std::vector<uint8_t> f = directMsg(a, "/block");
      b.frame(f);
      b.run(80);
    }
    check(starts(b.cli("get block.list"), "> 1-1 of 1\n1 0 key " + a.keyHex(7)), "/block in the DM made a key rule", b.cli("get block.list"));
    b.sync();

    // a name rule on adverts: the contact stays as it was
    b.cli("unblock all");
    advert(a);
    air(a, b);   // now "Bobby"
    b.cli("block name eve");
    a.cli("set name Eve");
    advert(a);
    air(a, b);
    check(!b.pushed(0x80), "an advert with a blocked name doesn't reach the app");
    check(starts(b.cli("get block.known 1 bob*"), "> 1-1 of 1\n" + a.keyHex(7) + " c Bobby"), "the contact keeps its old name",
          b.cli("get block.known 1 bob*"));

    // the rules survive a restart (they are in the settings)
    b.cli("block msg *spam*");
    b.run(4);   // loop() saves them
    Node b2(22);
    b2.fs = b.fs;   // the same flash
    b2.start();
    check(starts(b2.cli("get block.list"), "> 1-2 of 2\n1 0 name eve\n2 0 msg *spam*"), "rules are back after a restart",
          b2.cli("get block.list"));
    check(b.mesh.blockStateOk() && b2.mesh.blockStateOk(), "the stored state checks out");
  } catch (const HarnessStop& s) {
    printf("FAIL  stopped: %s\n", s.why);
    g_fail++;
  }
  printf(g_fail ? "%d check(s) failed\n" : "all checks passed\n", g_fail);
  return g_fail ? 1 : 0;
}
