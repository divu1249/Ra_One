import os
from typing import Any, Optional

from hardware_watchdog import ActuatorController

from .base import HardwareAdapter


class GPIOAdapter(HardwareAdapter):
    """GPIO output adapter backed by ActuatorController (mock by default, optional RPi.GPIO/gpiozero)."""

    name = "gpio"

    def __init__(
        self,
        controller: Optional[ActuatorController] = None,
        min_pin: int = 0,
        max_pin: int = 40,
    ) -> None:
        self.controller = controller or ActuatorController()
        self.min_pin = int(min_pin)
        self.max_pin = int(max_pin)
        self._backend_mode = os.getenv("RA_ONE_HARDWARE_BACKEND", "mock").strip().lower() or "mock"

    def write_pin(self, pin: int, value: int) -> dict[str, Any]:
        try:
            pin_num = int(pin)
        except (TypeError, ValueError):
            return {"ok": False, "error": f"Invalid GPIO pin '{pin}'."}

        if pin_num < self.min_pin or pin_num > self.max_pin:
            return {
                "ok": False,
                "error": f"GPIO pin {pin_num} out of allowed bounds [{self.min_pin}..{self.max_pin}].",
            }

        res = self.controller.write_gpio(pin_num, value)
        if not res.get("ok"):
            return res

        if self._backend_mode == "gpio":
            try:
                import RPi.GPIO as GPIO  # type: ignore

                GPIO.setmode(GPIO.BCM)
                GPIO.setup(pin_num, GPIO.OUT)
                GPIO.output(pin_num, GPIO.HIGH if res["value"] else GPIO.LOW)
            except Exception as exc:
                return {"ok": False, "error": f"GPIO hardware backend error: {exc}"}

        return res

    def read_pin(self, pin: int) -> dict[str, Any]:
        try:
            pin_num = int(pin)
        except (TypeError, ValueError):
            return {"ok": False, "error": f"Invalid GPIO pin '{pin}'."}
        if pin_num < self.min_pin or pin_num > self.max_pin:
            return {
                "ok": False,
                "error": f"GPIO pin {pin_num} out of allowed bounds [{self.min_pin}..{self.max_pin}].",
            }
        return {"ok": True, "pin": pin_num, "value": self.controller.gpio_states.get(pin_num, 0)}

    def emergency_stop(self) -> dict[str, Any]:
        return self.controller.cut_all()
