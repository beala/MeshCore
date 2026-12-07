#include "UITask.h"
#include "target.h"
#include <Arduino.h>
#include <helpers/CommonCLI.h>
#include <helpers/MillisDeadline.h>

#ifndef USER_BTN_PRESSED
#define USER_BTN_PRESSED LOW
#endif

#ifndef AUTO_OFF_MILLIS
  #define AUTO_OFF_MILLIS      20000  // 20 seconds
#endif
#define BOOT_SCREEN_MILLIS   4000   // 4 seconds

#define POWEROFF_DELAY 3000

void UITask::begin(NodePrefs* node_prefs, const char* build_date, const char* firmware_version, const char* role_lbl) {
  _prevBtnState = HIGH;
  _auto_off = millis() + AUTO_OFF_MILLIS;
  _auto_off_enabled = AUTO_OFF_MILLIS > 0;
  _started_at = millis();
  _node_prefs = node_prefs;
  _display->turnOn();

#if defined(PIN_USER_BTN) && defined(DISPLAY_CLASS)
  user_btn.begin();
#endif

  // the whole fluxcore version, e.g. v1.18.0-flux.124: it has no commit hash to strip, and with the
  // build date it wouldn't fit across the screen
  (void)build_date;
  snprintf(_version_info, sizeof(_version_info), "%s", firmware_version);

  _role_label = role_lbl;
}

long UITask::renderCurrScreen() {
  char tmp[80];
  if (millisWithin(_started_at, BOOT_SCREEN_MILLIS)) { // boot screen
    // fluxcore name
    _display->setColor(UIColor::corp_blue);
    _display->setTextSize(2);
    _display->drawTextCentered(_display->width() / 2, 3, "fluxcore");

    // fluxcore website
    const char* website = "fluxcore.party";
    _display->setColor(UIColor::primary_txt);
    _display->setTextSize(1);
    _display->drawTextCentered(_display->width() / 2, 22, website);

    // version info
    _display->setTextSize(1);
    _display->drawTextCentered(_display->width() / 2, 35, _version_info);

    // node type
    _display->drawTextCentered(_display->width() / 2, 48, _role_label);
  } else if (_powering_off_at > 0) {
    // fluxcore name
    _display->setColor(UIColor::corp_blue);
    _display->setTextSize(2);
    _display->drawTextCentered(_display->width() / 2, 3, "fluxcore");

    // fluxcore website
    const char* website = "fluxcore.party";
    _display->setColor(UIColor::primary_txt);
    _display->setTextSize(1);
    _display->drawTextCentered(_display->width()/ 2, 22, website);

    // Powering off
    const char* poweroff_string = "Turning OFF";
    uint16_t poffWidth = _display->getTextWidth(poweroff_string);
    _display->setCursor((_display->width() - poffWidth) / 2, 48);
    _display->drawTextCentered(_display->width()/2, 48, poweroff_string);
  } else {
    _display->setCursor(0, 0);
    _display->setTextSize(1);
    _display->setColor(UIColor::primary_txt);
    _display->print(_node_prefs->node_name);

    // freq / sf
    _display->setCursor(0, 20);
    sprintf(tmp, "FREQ: %06.3f SF%d", _node_prefs->freq, _node_prefs->sf);
    _display->print(tmp);

    // bw / cr
    _display->setCursor(0, 30);
    sprintf(tmp, "BW: %03.2f CR: %d", _node_prefs->bw, _node_prefs->cr);
    _display->print(tmp);
  }
  return 1000;   // 1 sec interval
}

void UITask::loop() {
#if defined(PIN_USER_BTN) && defined(DISPLAY_CLASS)
  int ev = user_btn.check();
  if (ev == BUTTON_EVENT_CLICK) {
    if (_display->isOn()) {
      // TODO: any action ?
    } else {
      _display->turnOn();
    }
    _auto_off = millis() + AUTO_OFF_MILLIS;   // extend auto-off timer
  } else if (ev == BUTTON_EVENT_LONG_PRESS) {
      _display->turnOn();
      Serial.println("Powering Off");
      _powering_off_at = millis() + POWEROFF_DELAY; 
  }
#endif

  BaseUITask::loop();

  if (_powering_off_at > 0) { // power off timer armed
#if defined(LED_PIN) && defined(LED_STATE_ON)
    digitalWrite(LED_PIN, LED_STATE_ON); // switch on the led until poweroff
    delay(1000);
    digitalWrite(LED_PIN, !LED_STATE_ON); // off LED
#endif
    if (millisDue(_powering_off_at)) {
      _board->powerOff();  // should not return
    }
  }
}
