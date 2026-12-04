#include "BaseUITask.h"
#include <Arduino.h>
#include <helpers/MillisDeadline.h>

void BaseUITask::loop() {
  if (_display->isOn()) {
    if (millisDue(_next_refresh)) {
      _display->startFrame();
      long interval = renderCurrScreen();
      _display->endFrame();

      _next_refresh = millis() + interval;
    }
    if (_auto_off_enabled && millisDue(_auto_off)) {
      _display->turnOff();
    }
  }
}