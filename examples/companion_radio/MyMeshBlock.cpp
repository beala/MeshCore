// Blocking (docs/blocking.md): channel messages, adverts and direct messages from people the owner has
// blocked are dropped before the app or the screen sees them. Forwarding is untouched: by the time any
// of these hooks runs, the packet has already been relayed and counted as seen.
//
// The rules, the matcher and every reply are in src/helpers/BlockList.* (plain C++, unit tested and
// fuzzed). This file wires them to the companion: the hooks, the commands, the radios it knows.

#include "MyMesh.h"

// The radios this one knows, for 'block key': its contacts (whole keys), then the adverts heard lately
// (7 bytes of key each). Pointers stay valid for the length of one command.
class MyMesh::BlockKnown : public block::Known {
  MyMesh& _m;
public:
  explicit BlockKnown(MyMesh& m) : _m(m) { }
  int count() override { return _m.getTotalContactSlots() + ADVERT_PATH_TABLE_SIZE; }
  bool get(int i, const uint8_t*& key, int& key_len, const char*& name) override {
    int slots = _m.getTotalContactSlots();
    if (i < 0) return false;
    if (i < slots) {
      const ContactInfo* c = _m.contactAt(i);
      if (c == NULL || c->type == ADV_TYPE_NONE || c->isEmptySlot()) return false;
      key = c->id.pub_key;
      key_len = PUB_KEY_SIZE;
      name = c->name;
      return true;
    }
    i -= slots;
    if (i >= ADVERT_PATH_TABLE_SIZE) return false;
    const AdvertPath& p = _m.advert_paths[i];
    if (p.recv_timestamp == 0) return false;
    key = p.pubkey_prefix;
    key_len = sizeof(p.pubkey_prefix);
    name = p.name;
    return true;
  }
};

// After the settings are read (at start, and after a clone copy brings new ones): check the saved rules
void MyMesh::loadBlock() {
  if (!_block.load(_prefs.block_n, _prefs.block_u)) {
    MESH_DEBUG_PRINTLN("blocking: the saved rules were damaged and were cleared");
  }
}

bool MyMesh::handleBlockCommand(const char* command, char* reply, bool& changed) {
  BlockKnown known(*this);
  return _block.command(command, &known, _block_seen, reply, BLOCK_REPLY_CAP, changed);
}

// '/block' and '/unblock' typed in a chat: a channel blocks names, a direct message blocks that contact
void MyMesh::handleBlockSlash(const ChatRef& from, bool unblock, const char* arg, char* reply) {
  bool changed = false;
  if (from.kind == CHAT_CHANNEL) {
    _block.slashChannel(unblock, arg, _block_seen, reply, BLOCK_REPLY_CAP, changed);
  } else {
    const ContactInfo* c = lookupContactByPubKey(from.pub_key, PUB_KEY_SIZE);
    if (c == NULL) {
      strcpy(reply, "Error: contact not found");
      return;
    }
    if (*arg) {
      strcpy(reply, unblock ? "Error: here it's just /unblock" : "Error: here it's just /block, for this contact");
      return;
    }
    _block.slashDirect(unblock, c->id.pub_key, c->name, reply, BLOCK_REPLY_CAP, changed);
  }
  if (changed) _block_save_pending = true;   // loop() saves it
}

// A channel message: true if it's blocked. A sender who isn't goes into the recent list.
bool MyMesh::blockChannelText(const char* text) {
  int tlen = (int) strnlen(text, MAX_FRAME_SIZE);
  if (_block.onChannel(text, tlen) >= 0) return true;
  int ne = block::nameEnd(text, tlen);
  if (ne > 0) _block_seen.add(text, ne);
  return false;
}

bool MyMesh::isAdvertBlocked(const mesh::Identity& id, const AdvertDataParser& parser, const ContactInfo* existing) {
  if (_block.count() == 0) return false;
  bool fav = existing && existing->type != ADV_TYPE_NONE && existing->isFav();
  const char* name = parser.getName();
  return _block.onSender(id.pub_key, PUB_KEY_SIZE, name, (int) strnlen(name, MAX_ADVERT_DATA_SIZE), fav,
                         block::WHAT_ADVERT) >= 0;
}

bool MyMesh::blockDirect(const ContactInfo& from) {
  if (_block.count() == 0) return false;
  return _block.onSender(from.id.pub_key, PUB_KEY_SIZE, from.name, (int) strnlen(from.name, sizeof(from.name)),
                         from.isFav(), block::WHAT_DIRECT) >= 0;
}

// A repaired damaged message ('dmg on'), its sender and the rest already split. name_lost: the name was
// in a lost piece, so only msg rules apply. A repaired text can have holes, so a pattern may miss.
bool MyMesh::blockDamaged(const DamagedMsg& m, const char* sender, const char* rest, bool name_lost) {
  if (_block.count() == 0) return false;
  int rlen = (int) strnlen(rest, MAX_FRAME_SIZE);
  if (m.kind == damaged::KIND_CHANNEL) {
    return _block.onChannelParts(name_lost ? NULL : sender, name_lost ? 0 : (int) strnlen(sender, 64),
                                 rest, rlen, block::WHAT_DAMAGED) >= 0;
  }
  // a direct message: m.name is the contact's name. Its key too, if the contact whose shared secret
  // read it can be found (only among those whose secret is already worked out: no key exchange here)
  const ContactInfo* from = NULL;
  bool fav = false;   // a favourite has that name: name rules don't apply (decision 1)
  int slots = getTotalContactSlots();
  for (int i = 0; i < slots && from == NULL; i++) {
    const ContactInfo* c = contactAt(i);
    if (c == NULL || c->type == ADV_TYPE_NONE) continue;
    if (strncmp(c->name, m.name, sizeof(c->name)) != 0) continue;
    if (c->isFav()) fav = true;
    if (c->shared_secret_valid && memcmp(c->getSharedSecret(self_id), m.secret, PUB_KEY_SIZE) == 0) from = c;
  }
  if (from) {
    return _block.onSender(from->id.pub_key, PUB_KEY_SIZE, from->name, (int) strnlen(from->name, sizeof(from->name)),
                           from->isFav(), block::WHAT_DAMAGED) >= 0;
  }
  return _block.onSender(NULL, 0, m.name, (int) strnlen(m.name, sizeof(m.name)), fav, block::WHAT_DAMAGED) >= 0;
}
