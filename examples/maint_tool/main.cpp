// Maint tool: a small nRF52 app that the flasher puts in place of the firmware for a minute, to copy the
// radio's data (key backup, filesystems, external flash chip) to the browser and to write it back.
//
// It reads and writes raw flash only. It never mounts a filesystem: fluxcore's filesystem code formats
// whatever it can't read, and on a radio still running upstream or an older fluxcore that would wipe the
// very data being backed up. No SoftDevice either (Bluefruit isn't started), so internal flash is written
// through the NVMC directly.
//
// Protocol on the USB serial port, one command per line ("\n"), numbers in hex:
//   I                 -> one JSON line: board, chip id, app start, regions
//   R <s> <addr> <len> -> per 4 KB: 'E' (erased, all 0xFF) or 'D' + 4096 bytes; then "OK\n"
//   H <s> <addr> <len> -> "H <sha256 hex>\n"
//   W <s> <addr>      -> then 4096 bytes: erase, write, check -> "OK\n" or "ERR <why>\n"
//   X <s> <addr>      -> erase 4 KB -> "OK\n"
//   B                 -> "OK\n", then restart into the serial bootloader (to flash the firmware)
// <s> is i (internal flash) or q (the external QSPI chip). Errors are "ERR <why>\n".
#include <Arduino.h>
#include <SHA256.h>
#if defined(MAINT_QSPI)
  #include <nrfx_qspi.h>
#endif

#ifndef MAINT_BOARD
  #define MAINT_BOARD "nrf52840"
#endif
#define MAINT_VERSION 1
#define SECTOR 4096u

// The data area on every nRF52 MeshCore layout: fluxcore's key vault (0xD0000), ExtraFS (0xD4000) and
// InternalFS (0xED000) up to the bootloader (0xF4000). Upstream and older builds keep their data inside
// it too (ExtraFS at 0xD4000 or none, InternalFS at 0xED000); the rest of it is app code there.
#define DATA_START 0xD0000u
#define DATA_END   0xF4000u

// The linker's --wrap flags from nrf52_base point millis() and _sbrk() at wrappers that live in the
// firmware's board code, which isn't built in here: plain pass-throughs.
extern "C" uint32_t __real_millis(void);
extern "C" uint32_t __wrap_millis(void) { return __real_millis(); }
extern "C" void* __real__sbrk(int incr);
extern "C" void* __wrap__sbrk(int incr) { return __real__sbrk(incr); }

extern "C" const uint32_t __isr_vector[];   // the app's vector table: where the app starts
static uint8_t buf[SECTOR] __attribute__((aligned(4)));
static uint8_t buf2[SECTOR] __attribute__((aligned(4)));
static char line[96];
static uint32_t qspi_size = 0;   // 0: no chip (or none answered)

static void reply(const char* s) { Serial.print(s); Serial.print('\n'); }
static void err(const char* why) { Serial.print("ERR "); Serial.print(why); Serial.print('\n'); }

// ---------------------------------------------------------------- internal flash (NVMC, no SoftDevice)
static void nvmc_wait() { while (NRF_NVMC->READY == NVMC_READY_READY_Busy) {} }

static void internal_erase(uint32_t addr) {
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Een; nvmc_wait();
  NRF_NVMC->ERASEPAGE = addr; nvmc_wait();
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Ren; nvmc_wait();
}

static void internal_write(uint32_t addr, const uint8_t* data) {
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Wen; nvmc_wait();
  for (uint32_t i = 0; i < SECTOR; i += 4) {
    uint32_t w;
    memcpy(&w, data + i, 4);
    if (w != 0xFFFFFFFFu) { *(volatile uint32_t*)(addr + i) = w; nvmc_wait(); }
  }
  NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Ren; nvmc_wait();
}

// ---------------------------------------------------------------- the QSPI chip (blocking nrfx calls)
#if defined(MAINT_QSPI)
static bool qspi_cmd(uint8_t op, uint8_t* rx, nrf_qspi_cinstr_len_t len) {
  nrf_qspi_cinstr_conf_t c = NRFX_QSPI_DEFAULT_CINSTR(op, len);
  return nrfx_qspi_cinstr_xfer(&c, NULL, rx) == NRFX_SUCCESS;
}

static bool qspi_up = false;          // the nRF52's QSPI block is started
static uint8_t qspi_id[3] = {0, 0, 0};   // the last answer to "read id", for the browser to show

// Starts the QSPI block and asks the chip who it is, for up to about 200 ms. A chip whose power the
// board switches (the X1's, on PIN_FLASH_EN) has only just been turned on when this first runs and
// answers nothing for some milliseconds, so one try isn't enough. Called again by every info request
// until a chip has answered.
static void qspi_start() {
  if (qspi_size) return;
  if (!qspi_up) {
    nrfx_qspi_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pins.sck_pin = g_ADigitalPinMap[PIN_QSPI_SCK];
    cfg.pins.csn_pin = g_ADigitalPinMap[PIN_QSPI_CS];
    cfg.pins.io0_pin = g_ADigitalPinMap[PIN_QSPI_IO0];
    cfg.pins.io1_pin = g_ADigitalPinMap[PIN_QSPI_IO1];
    cfg.pins.io2_pin = g_ADigitalPinMap[PIN_QSPI_IO2];
    cfg.pins.io3_pin = g_ADigitalPinMap[PIN_QSPI_IO3];
    cfg.prot_if.readoc = NRF_QSPI_READOC_FASTREAD;     // single line: works whatever the chip's quad setting
    cfg.prot_if.writeoc = NRF_QSPI_WRITEOC_PP;
    cfg.prot_if.addrmode = NRF_QSPI_ADDRMODE_24BIT;
    cfg.phy_if.sck_freq = NRF_QSPI_FREQ_32MDIV2;
    cfg.phy_if.spi_mode = NRF_QSPI_MODE_0;
    if (nrfx_qspi_init(&cfg, NULL, NULL) != NRFX_SUCCESS) {
      nrfx_qspi_uninit();   // so the next try can start it again
      return;
    }
    qspi_up = true;
  }
  for (int k = 0; k < 20 && !qspi_size; k++) {
    delay(10);
    qspi_cmd(0xAB, NULL, NRF_QSPI_CINSTR_LEN_1B);      // out of deep power-down, if the firmware put it there
    delay(1);
    uint8_t id[3] = {0, 0, 0};
    if (!qspi_cmd(0x9F, id, NRF_QSPI_CINSTR_LEN_4B)) continue;
    memcpy(qspi_id, id, 3);
    if (id[0] == 0x00 || id[0] == 0xFF || id[2] < 16 || id[2] > 27) continue;   // nothing (sane) answered
    qspi_size = 1u << id[2];
  }
}
static bool qspi_read(uint32_t addr, uint8_t* dst) { return nrfx_qspi_read(dst, SECTOR, addr) == NRFX_SUCCESS; }
static bool qspi_erase(uint32_t addr) { return nrfx_qspi_erase(NRF_QSPI_ERASE_LEN_4KB, addr) == NRFX_SUCCESS; }
static bool qspi_write(uint32_t addr, const uint8_t* data) {
  for (uint32_t i = 0; i < SECTOR; i += 256) {   // one page program at a time
    bool blank = true;
    for (uint32_t k = 0; k < 256 && blank; k++) blank = data[i + k] == 0xFF;
    if (!blank && nrfx_qspi_write(data + i, 256, addr + i) != NRFX_SUCCESS) return false;
  }
  return true;
}
#endif

// ---------------------------------------------------------------- one 4 KB sector, either space
static bool read_sector(char s, uint32_t addr, uint8_t* dst) {
  if (s == 'i') { memcpy(dst, (const void*)addr, SECTOR); return true; }
#if defined(MAINT_QSPI)
  if (s == 'q') return qspi_read(addr, dst);
#endif
  return false;
}

static bool range_ok(char s, uint32_t addr, uint32_t len, bool writing) {
  if (len == 0 || (addr % SECTOR) || (len % SECTOR) || addr + len < addr) return false;
  if (s == 'i') return writing ? (addr >= DATA_START && addr + len <= DATA_END) : (addr + len <= DATA_END);
  if (s == 'q') return qspi_size && addr + len <= qspi_size;
  return false;
}

static void cmd_info() {
#if defined(MAINT_QSPI)
  qspi_start();   // again, if no chip answered at the start
#endif
  char out[400];
  int n = snprintf(out, sizeof(out),
    "{\"maint\":%d,\"board\":\"%s\",\"id\":\"%08lx%08lx\",\"app\":%lu,"
    "\"regions\":[{\"s\":\"i\",\"name\":\"data\",\"addr\":%lu,\"len\":%lu}",
    MAINT_VERSION, MAINT_BOARD, (unsigned long)NRF_FICR->DEVICEID[1], (unsigned long)NRF_FICR->DEVICEID[0],
    (unsigned long)(uintptr_t)__isr_vector, (unsigned long)DATA_START, (unsigned long)(DATA_END - DATA_START));
  if (qspi_size && n > 0 && n < (int)sizeof(out))
    n += snprintf(out + n, sizeof(out) - n, ",{\"s\":\"q\",\"name\":\"qspi\",\"addr\":0,\"len\":%lu}", (unsigned long)qspi_size);
  if (n > 0 && n < (int)sizeof(out))
#if defined(MAINT_QSPI)
    snprintf(out + n, sizeof(out) - n, "],\"qspi_expected\":true,\"qspi_id\":\"%02x%02x%02x\"}",
             qspi_id[0], qspi_id[1], qspi_id[2]);
#else
    snprintf(out + n, sizeof(out) - n, "],\"qspi_expected\":false}");
#endif
  reply(out);
}

static void cmd_read(char s, uint32_t addr, uint32_t len) {
  if (!range_ok(s, addr, len, false)) { err("bad range"); return; }
  for (uint32_t a = addr; a < addr + len; a += SECTOR) {
    if (!read_sector(s, a, buf)) { err("read failed"); return; }
    bool blank = true;
    for (uint32_t i = 0; i < SECTOR && blank; i += 4) blank = *(uint32_t*)(buf + i) == 0xFFFFFFFFu;
    if (blank) Serial.write('E');
    else { Serial.write('D'); Serial.write(buf, SECTOR); }
  }
  reply("OK");
}

static void cmd_hash(char s, uint32_t addr, uint32_t len) {
  if (!range_ok(s, addr, len, false)) { err("bad range"); return; }
  SHA256 h;
  for (uint32_t a = addr; a < addr + len; a += SECTOR) {
    if (!read_sector(s, a, buf)) { err("read failed"); return; }
    h.update(buf, SECTOR);
  }
  uint8_t d[32];
  h.finalize(d, sizeof(d));
  char out[70] = "H ";
  for (int i = 0; i < 32; i++) snprintf(out + 2 + i * 2, 3, "%02x", d[i]);
  reply(out);
}

static bool erase_sector(char s, uint32_t addr) {
  if (s == 'i') { internal_erase(addr); return true; }
#if defined(MAINT_QSPI)
  if (s == 'q') return qspi_erase(addr);
#endif
  return false;
}

static void cmd_write(char s, uint32_t addr, bool erase_only) {
  if (!range_ok(s, addr, SECTOR, true)) { err("bad range"); return; }
  if (!erase_only) {
    uint32_t got = 0, t = millis();
    while (got < SECTOR && millis() - t < 5000) {
      int n = Serial.read(buf + got, SECTOR - got);
      if (n > 0) { got += n; t = millis(); }
    }
    if (got < SECTOR) { err("data cut short"); return; }
  } else {
    memset(buf, 0xFF, SECTOR);
  }
  if (!erase_sector(s, addr)) { err("erase failed"); return; }
  bool ok = true;
  if (!erase_only) {
    if (s == 'i') internal_write(addr, buf);
#if defined(MAINT_QSPI)
    else ok = qspi_write(addr, buf);
#endif
  }
  if (!ok || !read_sector(s, addr, buf2) || memcmp(buf, buf2, SECTOR) != 0) { err("check after write failed"); return; }
  reply("OK");
}

void setup() {
  Serial.begin(115200);
#if defined(MAINT_QSPI)
  qspi_start();
#endif
}

void loop() {
  static int len = 0;
  while (Serial.available()) {
    int c = Serial.read();
    if (c == '\r') continue;
    if (c != '\n') { if (len < (int)sizeof(line) - 1) line[len++] = (char)c; continue; }
    line[len] = 0;
    len = 0;
    char op = 0, s = 0;
    unsigned long a = 0, l = 0;
    int n = sscanf(line, "%c %c %lx %lx", &op, &s, &a, &l);
    if (n < 1) continue;
    switch (op) {
      case 'I': cmd_info(); break;
      case 'R': if (n == 4) cmd_read(s, a, l); else err("usage"); break;
      case 'H': if (n == 4) cmd_hash(s, a, l); else err("usage"); break;
      case 'W': if (n >= 3) cmd_write(s, a, false); else err("usage"); break;
      case 'X': if (n >= 3) cmd_write(s, a, true); else err("usage"); break;
      case 'B': reply("OK"); Serial.flush(); delay(200); enterSerialDfu(); break;
      default: err("unknown command"); break;
    }
    return;   // one command per loop, so USB keeps being serviced
  }
}
