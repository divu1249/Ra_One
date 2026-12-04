import os
from typing import Any, Callable, Optional

from hardware_watchdog import ActuatorController

from .base import HardwareAdapter


class SerialUARTAdapter(HardwareAdapter):
    """Serial/UART adapter backed by ActuatorController with optional ACK handshake check (D5)."""

    name = "serial"

    def __init__(
        self,
        controller: Optional[ActuatorController] = None,
        max_payload_bytes: int = 512,
        baudrate: int = 115200,
        require_ack: Optional[bool] = None,
        ack_fn: Optional[Callable[[str, str], str]] = None,
    ) -> None:
        self.controller = controller or ActuatorController()
        self.max_payload_bytes = max(1, int(max_payload_bytes))
        self.baudrate = max(300, int(baudrate))
        self._backend_mode = os.getenv("RA_ONE_SERIAL_BACKEND", "mock").strip().lower() or "mock"
        self.require_ack = (
            bool(require_ack)
            if require_ack is not None
            else os.getenv("RA_ONE_SERIAL_REQUIRE_ACK", "false").strip().lower() == "true"
        )
        self._ack_fn = ack_fn

    def send(self, port: str, payload: str) -> dict[str, Any]:
        clean_port = (port or "").strip()
        if not clean_port:
            return {"ok": False, "error": "Serial port must be non-empty."}

        raw_bytes = (payload or "").encode("utf-8", errors="replace")
        if len(raw_bytes) > self.max_payload_bytes:
            return {
                "ok": False,
                "error": f"Serial payload exceeds {self.max_payload_bytes} byte limit ({len(raw_bytes)} bytes).",
            }

        res = self.controller.send_serial(clean_port, payload)
        if not res.get("ok"):
            return res

        if self._backend_mode == "pyserial":
            try:
                import serial  # type: ignore

                with serial.Serial(clean_port, baudrate=self.baudrate, timeout=1.0) as ser:
                    ser.write(raw_bytes)
                    ser.flush()
                    if self.require_ack:
                        ack = ser.readline().decode("ascii", errors="replace").strip()
                        if not ack.startswith("ACK"):
                            return {"ok": False, "error": f"Serial handshake ACK failed (got {ack!r})."}
                        res["ack"] = ack
            except Exception as exc:
                return {"ok": False, "error": f"Serial UART backend error: {exc}"}
        elif self.require_ack:
            ack = self._ack_fn(clean_port, payload) if self._ack_fn else ""
            if not str(ack).startswith("ACK"):
                return {"ok": False, "error": f"Serial handshake ACK failed (got {ack!r})."}
            res["ack"] = ack

        return res

    def emergency_stop(self) -> dict[str, Any]:
        return self.controller.cut_all()
