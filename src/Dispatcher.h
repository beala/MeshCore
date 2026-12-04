#pragma once

#include <MeshCore.h>
#include <Identity.h>
#include <Packet.h>
#include <Utils.h>
#include <string.h>

namespace mesh {

/**
 * \brief  Abstraction of local/volatile clock with Millisecond granularity.
*/
class MillisecondClock {
public:
  virtual unsigned long getMillis() = 0;
};

/**
 * \brief  Abstraction of this device's packet radio.
*/
class Radio {
public:
  virtual void begin() { }

  /**
   * \brief  polls for incoming raw packet.
   * \param  bytes  destination to store incoming raw packet.
   * \param  sz   maximum packet size allowed.
   * \returns 0 if no incoming data, otherwise length of complete packet received.
  */
  virtual int recvRaw(uint8_t* bytes, int sz) = 0;

  /**
   * \returns  estimated transmit air-time needed for packet of 'len_bytes', in milliseconds.
  */
  virtual uint32_t getEstAirtimeFor(int len_bytes) = 0;

  virtual float packetScore(float snr, int packet_len) = 0;

  /**
   * \brief  starts the raw packet send. (no wait)
   * \param  bytes   the raw packet data
   * \param  len  the length in bytes
   * \returns true if successfully started
  */
  virtual bool startSendRaw(const uint8_t* bytes, int len) = 0;

  /**
   * \returns true if the previous 'startSendRaw()' completed successfully.
  */
  virtual bool isSendComplete() = 0;

  /**
   * \brief  a hook for doing any necessary clean up after transmit.
  */
  virtual void onSendFinished() = 0;

  /**
   * \brief  do any processing needed on each loop cycle
   */
  virtual void loop() { }

  virtual int getNoiseFloor() const { return 0; }

  virtual void triggerNoiseFloorCalibrate(int threshold) { }

  virtual void setCADEnabled(bool enable) { }

  virtual void resetAGC() { }

  virtual bool isInRecvMode() const = 0;

  /**
   * \returns  true if the radio is currently mid-receive of a packet.
  */
  virtual bool isReceiving() { return false; }

  virtual float getLastRSSI() const { return 0; }
  virtual float getLastSNR() const { return 0; }

  /**
   * \brief  keep the bytes of the latest packet that failed the CRC check in buf (sz bytes), for reading
   *          what came through (helpers/DamagedRx). NULL stops it.
   */
  virtual void keepDamaged(uint8_t* buf, int sz) { (void)buf; (void)sz; }
  /**
   * \returns  the length of a damaged packet kept since the last call (0 if none), with its SNR and RSSI
   */
  virtual int takeDamaged(float* snr, float* rssi) { (void)snr; (void)rssi; return 0; }

  /**
   * \brief  the frequency error of the last packet read (good or not), in Hz: how far its sender's
   *          carrier was from ours (helpers/FreqPrint). False if this radio doesn't measure it.
   */
  virtual bool getLastFreqError(int32_t* hz) const { (void)hz; return false; }
  /**
   * \brief  the same, for the damaged packet takeDamaged() last returned
   */
  virtual bool getDamagedFreqError(int32_t* hz) const { (void)hz; return false; }

  /**
   * \returns  the receiver gain step used for the last received packet, or -1 if the radio can't report it.
   */
  virtual int getLastGainStep() const { return -1; }

  /**
   * \brief  lets the radio driver answer its own CLI commands, eg. for radio-specific diagnostics.
   * \returns  true if the command was handled, with the reply in 'reply'.
   */
  virtual bool handleCommand(const char* command, uint32_t sender_timestamp, char* reply) { return false; }

  /**
   * \brief  clock correction (helpers/ClockCal.h): called on every loop; a radio that measures the clock
   *         sets the clock's rate trim
   */
  virtual void clockTick(RTCClock& rtc) { (void)rtc; }

  /**
   * \brief  Some radios can also listen to a second LoRa network (eg. Meshtastic) between their own
   *         packets. Packets heard there never reach the mesh; read them with recvSide().
   *         Turning this on or off may restart the radio: apply the radio settings again afterwards.
   * \param  sync  one-byte LoRa sync word of the other network
   * \returns  false if this radio can't do it, or the settings aren't valid.
   */
  virtual bool setSideListen(float freq, float bw, uint8_t sf, uint8_t cr, uint8_t sync, uint8_t preamble) { return false; }
  virtual void stopSideListen() { }
  virtual bool isSideListening() const { return false; }
  /**
   * \returns  length of the next packet heard on the second network (0 = none), with its RSSI and SNR.
   */
  virtual int recvSide(uint8_t* bytes, int sz, float* rssi, float* snr) { return 0; }

  /**
   * \brief  Settings for a short FSK listen away from the mesh (eg. weather sensors).
   */
  struct FskListen {
    float freq;          // MHz
    float kbps;          // bit rate
    float dev_khz;       // frequency deviation of the transmitter
    float rxbw_khz;      // receiver bandwidth
    uint8_t sync[8];     // sync word, first byte first
    uint8_t sync_len;    // bytes
    uint16_t pkt_len;    // fixed number of bytes received after the sync word (LR2021: up to 552, a FIS-B frame)
    uint8_t sync_bits;   // 0 = sync_len * 8; else the sync word is its last sync_bits bits (eg. 36 for UAT)
    bool no_preamble;    // the transmitter sends no 0101.. preamble: search for the sync word directly
    uint8_t pre_det_bits;  // preamble bits to detect (0 = 16, or none with no_preamble); for experiments.
                           // MODEM_OOK: the detector's pattern repeats + 1 (0 = 31: no sync word timeout)
    // MODEM_ADSB: 1090 MHz Mode S extended squitters (OOK, pulse position), 11 bytes each after the
    // radio checks their parity; only freq, rxbw_khz, pkt_len, thresh_db and gain apply
    uint8_t modem;         // MODEM_GFSK or MODEM_ADSB
    uint8_t thresh_db;     // ADS-B: detection threshold above the noise (0 = the radio's default)
    uint8_t gain;          // ADS-B: fixed receiver gain step (0 = automatic)
    int8_t thresh_dbm;     // OOK (ADS-B, meters): a fixed detection threshold in dBm instead (0 = relative)
    // MODEM_OOK: on-off keyed chips at kbps (eg. utility meters, 32.768), no line coding: the radio
    // finds ook_pattern (its first chip in the LSB), then the sync word in sync[] (up to 4 bytes),
    // and hands over the pkt_len bytes of raw chips after it. freq, rxbw_khz, thresh_db, gain apply.
    uint16_t ook_pattern;
    uint8_t ook_pattern_bits;
  };
  enum { MODEM_GFSK = 0, MODEM_ADSB = 1, MODEM_OOK = 3 };   // 2 was the radar's pulse mode
  /**
   * \brief  Some radios can step away from the mesh for a moment to receive FSK packets, then come
   *         back. The listen starts as soon as the radio isn't busy with a mesh packet, and lasts
   *         ms (or until stopFskListen()). Mesh transmits end it early. Packets heard go to recvFsk().
   * \returns  false if this radio can't do it.
   */
  virtual bool startFskListen(const FskListen& cfg, uint32_t ms) { return false; }
  virtual void stopFskListen() { }
  /**
   * \returns  0 = no listen pending, 1 = waiting for the radio, 2 = listening
   */
  virtual int fskListenState() const { return 0; }
  /**
   * \returns  how long the last listen actually ran, in ms (0 = it never started)
   */
  virtual uint32_t lastFskListenMillis() const { return 0; }
  /**
   * \returns  length of the next FSK packet received (0 = none), with its RSSI.
   */
  virtual int recvFsk(uint8_t* bytes, int sz, float* rssi) { return 0; }

  /**
   * \brief  A fast point-to-point link away from the mesh, for copying a radio. It starts in GFSK
   *         (250 kbps, the same framing on every chip that has it); linkSetMode() moves it to a
   *         faster mode both ends have (FLRC between two LR2021s). While it's up the radio does
   *         nothing else: the caller stops calling the mesh loop, and calls linkStop() to return
   *         to the mesh. Packets are 7..255 bytes.
   * \returns  false if this radio can't do it.
   */
  enum { LINK_GFSK = 0, LINK_FLRC = 1 };
  /** \returns  the link modes this radio has, a bit per mode (0 = no link) */
  virtual uint8_t linkModes() const { return 0; }
  virtual bool linkStart(float freq, int8_t dbm) { return false; }
  virtual bool linkSetMode(uint8_t mode) { return false; }
  /** nothing heard when an answer was due: a radio that can go deaf sets its receiver up again */
  virtual void linkStalled() { }
  virtual bool linkSend(const uint8_t* bytes, int len) { return false; }
  /** \returns  length of the next packet received (0 = none), with its RSSI */
  virtual int linkRecv(uint8_t* bytes, int sz, float* rssi) { return 0; }
  virtual void linkStop() { }
  /** the link's packets received, those that failed their CRC, and the times receive had stopped
   *  without a packet and was started again, since boot */
  virtual void linkStats(uint32_t* ok, uint32_t* bad, uint32_t* restarts) const { *ok = 0; *bad = 0; *restarts = 0; }
};

/**
 * \brief  An abstraction for managing instances of Packets (eg. in a static pool),
 *        and for managing the outbound packet queue.
*/
class PacketManager {
public:
  virtual Packet* allocNew() = 0;
  virtual void free(Packet* packet) = 0;

  virtual void queueOutbound(Packet* packet, uint8_t priority, uint32_t scheduled_for) = 0;
  virtual Packet* getNextOutbound(uint32_t now) = 0;    // by priority
  virtual int getOutboundCount(uint32_t now) const = 0;
  virtual int getOutboundTotal() const = 0;
  virtual int getFreeCount() const = 0;
  virtual Packet* getOutboundByIdx(int i) = 0;
  virtual Packet* removeOutboundByIdx(int i) = 0;
  virtual void queueInbound(Packet* packet, uint32_t scheduled_for) = 0;
  virtual Packet* getNextInbound(uint32_t now) = 0;
};

typedef uint32_t  DispatcherAction;

#define ACTION_RELEASE           (0)
#define ACTION_MANUAL_HOLD       (1)
#define ACTION_RETRANSMIT(pri)   (((uint32_t)1 + (pri))<<24)
#define ACTION_RETRANSMIT_DELAYED(pri, _delay)  ((((uint32_t)1 + (pri))<<24) | (_delay))

#define ERR_EVENT_FULL              (1 << 0)
#define ERR_EVENT_CAD_TIMEOUT       (1 << 1)
#define ERR_EVENT_STARTRX_TIMEOUT   (1 << 2)
#define ERR_EVENT_DIAG1             (1 << 8)    // role-specific error flag

/**
 * \brief  The low-level task that manages detecting incoming Packets, and the queueing
 *      and scheduling of outbound Packets.
*/
class Dispatcher {
  Packet* outbound;  // current outbound packet
  unsigned long outbound_expiry, outbound_start, total_air_time, rx_air_time;
  unsigned long next_tx_time;
  unsigned long cad_busy_start;
  unsigned long radio_nonrx_start;
  unsigned long next_floor_calib_time, next_agc_reset_time;
  bool  prev_isrecv_mode;
  uint32_t n_sent_flood, n_sent_direct;
  uint32_t n_recv_flood, n_recv_direct;
  unsigned long tx_budget_ms;
  unsigned long last_budget_update;
  unsigned long duty_cycle_window_ms;

  void processRecvPacket(Packet* pkt);
  void updateTxBudget();

protected:
  PacketManager* _mgr;
  Radio* _radio;
  MillisecondClock* _ms;
  uint16_t _err_flags;

  Dispatcher(Radio& radio, MillisecondClock& ms, PacketManager& mgr)
    : _mgr(&mgr), _radio(&radio), _ms(&ms)
  {
    outbound = NULL;
    total_air_time = rx_air_time = 0;
    next_tx_time = ms.getMillis();
    cad_busy_start = 0;
    next_floor_calib_time = next_agc_reset_time = 0;
    _err_flags = 0;
    radio_nonrx_start = 0;
    prev_isrecv_mode = true;
    tx_budget_ms = 0;
    last_budget_update = 0;
    duty_cycle_window_ms = 3600000;
  }

  virtual DispatcherAction onRecvPacket(Packet* pkt) = 0;

  virtual void logRxRaw(float snr, float rssi, const uint8_t raw[], int len) { }   // custom hook

  virtual void logRx(Packet* packet, int len, float score) { }   // hooks for custom logging
  virtual void logTx(Packet* packet, int len) { }
  virtual void logTxFail(Packet* packet, int len) { }

  virtual void onPacketSent(Packet* packet) { }    // a packet finished transmitting (before it's freed)
  virtual void onPacketHeard(Packet* packet) { }   // every received packet, before any delay or filtering
  virtual const char* getLogDateTime() { return ""; }

  virtual float getAirtimeBudgetFactor() const;
  virtual int calcRxDelay(float score, uint32_t air_time) const;
  virtual uint32_t getCADFailRetryDelay() const;
  virtual uint32_t getCADFailMaxDuration() const;
  virtual int getInterferenceThreshold() const { return 0; }    // disabled by default
  virtual bool getCADEnabled() const { return false; }    // hardware CAD disabled by default
  virtual int getAGCResetInterval() const { return 0; }    // disabled by default
  virtual unsigned long getDutyCycleWindowMs() const { return 3600000; }

public:
  void begin();
  void loop();

  Packet* obtainNewPacket();
  void releasePacket(Packet* packet);
  void sendPacket(Packet* packet, uint8_t priority, uint32_t delay_millis=0);

  unsigned long getTotalAirTime() const { return total_air_time; }
  unsigned long getReceiveAirTime() const {return rx_air_time; }
  unsigned long getRemainingTxBudget() const { return tx_budget_ms; }
  uint32_t getNumSentFlood() const { return n_sent_flood; }
  uint32_t getNumSentDirect() const { return n_sent_direct; }
  uint32_t getNumRecvFlood() const { return n_recv_flood; }
  uint32_t getNumRecvDirect() const { return n_recv_direct; }
  void resetStats() {
    n_sent_flood = n_sent_direct = n_recv_flood = n_recv_direct = 0;
    _err_flags = 0;
  }

  // helper methods
  bool millisHasNowPassed(unsigned long timestamp) const;
  bool isTransmitting() const { return outbound != NULL; }   // a send is in progress
  unsigned long futureMillis(int millis_from_now) const;

  bool tryParsePacket(Packet* pkt, const uint8_t* raw, int len);

private:
  void checkRecv();
  void checkSend();
};

}
