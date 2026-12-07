// Bluetooth bonds as flat files in InternalFS, in place of the Bluefruit library's folders.
//
// Bluefruit keeps each bond in /adafruit/bond_prph/<MAC> or /adafruit/bond_cntr/<MAC>. Under littlefs 2
// with 4 KB blocks (docs/littlefs2_plan.md) every folder costs two blocks, and a companion's InternalFS
// has seven, so the three folders alone would take six. Here the same files are /bp_<MAC> and /bc_<MAC>
// in the root. The functions below replace Bluefruit's (utility/bonding.cpp) through the linker's
// --wrap (platformio.ini), and do what they did, file for file; only the names and the folder walks
// change. FsSwitch.cpp renames old bonds the same way when it brings InternalFS over from littlefs 1.
//
// Based on bonding.cpp from the Adafruit nRF52 core (BSD license, Copyright (c) 2018 Adafruit Industries).
#if defined(NRF52_PLATFORM)

#include <Arduino.h>
#include <bluefruit.h>
#include <utility/bonding.h>
#include <InternalFileSystem.h>
#include "FlatBonds.h"

using namespace Adafruit_LittleFS_Namespace;

#define SVC_CONTEXT_FLAG (BLE_GATTS_SYS_ATTR_FLAG_SYS_SRVCS | BLE_GATTS_SYS_ATTR_FLAG_USR_SRVCS)

static const char* prefix(uint8_t role) { return role == BLE_GAP_ROLE_PERIPH ? FLATBONDS_PRPH : FLATBONDS_CNTR; }

static void get_fname(char* fname, size_t n, uint8_t role, uint8_t const mac[6]) {
  snprintf(fname, n, "/%s%02X%02X%02X%02X%02X%02X", prefix(role), mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool bdata_skip_field(File* file) {
  int len = file->read();
  VERIFY(len > 0);
  file->seek(len + file->position());
  return true;
}

static void bdata_write(File* file, void const* buffer, uint16_t bufsize) {
  file->write((uint8_t) bufsize);
  file->write((uint8_t const*) buffer, bufsize);
}

// Calls fn for each bond file of a role (a root file named <prefix><12 hex digits>).
template <typename F>
static void for_each_bond(uint8_t role, F fn) {
  File dir("/", FILE_O_READ, InternalFS);
  if (!dir) return;
  const char* pre = prefix(role);
  size_t plen = strlen(pre);
  File file(InternalFS);
  while ((file = dir.openNextFile(FILE_O_READ))) {
    const char* name = file.name();
    bool mine = !file.isDirectory() && strncmp(name, pre, plen) == 0 && strlen(name) == plen + 12;
    if (mine) {
      if (!fn(file)) { file.close(); break; }
    }
    file.close();
  }
  dir.close();
}

extern "C" {

void __wrap__Z9bond_initv(void) {
  InternalFS.begin();
}

static void bond_save_keys_dfr(uint8_t role, uint16_t conn_hdl, bond_keys_t const* bkeys) {
  uint8_t const* mac = bkeys->peer_id.id_addr_info.addr;
  char filename[24];
  get_fname(filename, sizeof(filename), role, mac);

  if (InternalFS.exists(filename)) InternalFS.remove(filename);

  File file(filename, FILE_O_WRITE, InternalFS);
  VERIFY(file, );

  bdata_write(&file, bkeys, sizeof(bond_keys_t));

  char devname[CFG_MAX_DEVNAME_LEN] = { 0 };
  Bluefruit.Connection(conn_hdl)->getPeerName(devname, CFG_MAX_DEVNAME_LEN);
  if (!devname[0]) {
    snprintf(devname, sizeof(devname), "%02X:%02X:%02X:%02X:%02X:%02X", mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]);
  }
  bdata_write(&file, devname, strlen(devname) + 1);
  file.close();
}

bool __wrap__Z14bond_save_keyshtPK11bond_keys_t(uint8_t role, uint16_t conn_hdl, bond_keys_t const* bkeys) {
  return ada_callback(NULL, 0, bond_save_keys_dfr, role, conn_hdl, bkeys);
}

bool __wrap__Z14bond_load_keyshP14ble_gap_addr_tP11bond_keys_t(uint8_t role, ble_gap_addr_t* addr, bond_keys_t* bkeys) {
  bool ret = false;
  switch (addr->addr_type) {
    case BLE_GAP_ADDR_TYPE_PUBLIC:
    case BLE_GAP_ADDR_TYPE_RANDOM_STATIC: {
      char filename[24];
      get_fname(filename, sizeof(filename), role, addr->addr);
      File file(InternalFS);
      if (file.open(filename, FILE_O_READ)) {
        int keylen = file.read();
        if (keylen > 0 && keylen <= (int) sizeof(bond_keys_t)) {
          file.read((uint8_t*) bkeys, keylen);
          ret = true;
        }
      }
      file.close();
    } break;

    case BLE_GAP_ADDR_TYPE_RANDOM_PRIVATE_RESOLVABLE:
      for_each_bond(role, [&](File& file) {
        int keylen = file.read();
        if (keylen == sizeof(bond_keys_t)) {
          file.read((uint8_t*) bkeys, keylen);
          if (Bluefruit.Security.resolveAddress(addr, &bkeys->peer_id.id_info)) { ret = true; return false; }
        }
        return true;
      });
      break;

    default: return false;
  }
  return ret;
}

static void bond_save_cccd_dfr(uint8_t role, uint16_t conn_hdl, ble_gap_addr_t const* id_addr) {
  uint16_t len = 0;
  sd_ble_gatts_sys_attr_get(conn_hdl, NULL, &len, SVC_CONTEXT_FLAG);
  VERIFY(len, );

  uint8_t sys_attr[len];
  VERIFY_STATUS(sd_ble_gatts_sys_attr_get(conn_hdl, sys_attr, &len, SVC_CONTEXT_FLAG), );

  char filename[24];
  get_fname(filename, sizeof(filename), role, id_addr->addr);

  File file(filename, FILE_O_WRITE, InternalFS);
  VERIFY(file, );

  file.seek(0);   // write mode starts at the end
  bdata_skip_field(&file);   // key
  bdata_skip_field(&file);   // name

  bool do_write = true;
  if (len == ((uint16_t) file.read())) {
    uint8_t old_data[len];
    file.read(old_data, len);
    if (0 == memcmp(sys_attr, old_data, len)) {
      do_write = false;
    } else {
      file.seek(file.size() - (len + 1));
    }
  }
  if (do_write) bdata_write(&file, sys_attr, len);
  file.close();
}

bool __wrap__Z14bond_save_cccdhtPK14ble_gap_addr_t(uint8_t role, uint16_t conn_hdl, ble_gap_addr_t const* id_addr) {
  return ada_callback(id_addr, sizeof(ble_gap_addr_t), bond_save_cccd_dfr, role, conn_hdl, id_addr);
}

bool __wrap__Z14bond_load_cccdhtPK14ble_gap_addr_t(uint8_t role, uint16_t conn_hdl, ble_gap_addr_t const* id_addr) {
  bool loaded = false;
  char filename[24];
  get_fname(filename, sizeof(filename), role, id_addr->addr);

  File file(filename, FILE_O_READ, InternalFS);
  if (file) {
    bdata_skip_field(&file);
    bdata_skip_field(&file);
    int len = file.read();
    if (len > 0) {
      uint8_t sys_attr[len];
      file.read(sys_attr, len);
      if (ERROR_NONE == sd_ble_gatts_sys_attr_set(conn_hdl, sys_attr, len, SVC_CONTEXT_FLAG)) loaded = true;
    }
  }
  file.close();
  return loaded;
}

void __wrap__Z15bond_print_listh(uint8_t role) {
  for_each_bond(role, [&](File& file) {
    if (bdata_skip_field(&file)) {
      int len = file.read();
      if (len > 0) {
        char devname[len];
        file.read(devname, len);
        devname[len - 1] = 0;
        PRINTF("  %s : %s (%lu bytes)\n", file.name(), devname, file.size());
      }
    }
    return true;
  });
  PRINTF("\n");
}

static void clear_role(uint8_t role) {
  // collect first, then remove: removing while the folder is open would upset the walk
  char names[16][24];
  while (true) {
    int n = 0;
    for_each_bond(role, [&](File& file) {
      snprintf(names[n], sizeof(names[n]), "/%s", file.name());
      return ++n < 16;
    });
    for (int i = 0; i < n; i++) InternalFS.remove(names[i]);
    if (n < 16) break;
  }
}

void __wrap__Z15bond_clear_prphv(void) { clear_role(BLE_GAP_ROLE_PERIPH); }
void __wrap__Z15bond_clear_cntrv(void) { clear_role(BLE_GAP_ROLE_CENTRAL); }
void __wrap__Z14bond_clear_allv(void) { clear_role(BLE_GAP_ROLE_PERIPH); clear_role(BLE_GAP_ROLE_CENTRAL); }

void __wrap__Z15bond_remove_keyhPK14ble_gap_addr_t(uint8_t role, ble_gap_addr_t const* id_addr) {
  char filename[24];
  get_fname(filename, sizeof(filename), role, id_addr->addr);
  InternalFS.remove(filename);
}

}  // extern "C"

#endif
