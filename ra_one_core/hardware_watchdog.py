import hashlib
import hmac
import os
import secrets
import time
from abc import ABC, abstractmethod
from typing import Any, Optional


class WatchdogTransport(ABC):
    @abstractmethod
    def send_frame(self, frame: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def miss_tick(self) -> None:
        raise NotImplementedError


class MockESP32Watchdog(WatchdogTransport):
    """Simulates an external MCU watchdog (ESP32 over UART) with boot counter + nonce replay guard."""

    def __init__(self, secret: bytes, max_missed: int = 3, boot_counter: int = 1) -> None:
        self._secret = secret
        self.max_missed = max(1, int(max_missed))
        self.boot_counter = max(1, int(boot_counter))
        self.relays_energized = True
        self.missed_count = 0
        self.last_seq = 0
        self.trip_reason: Optional[str] = None
        self.frames_received: list[str] = []
        self.last_ack: str = ""

    def simulate_mcu_reboot(self) -> int:
        self.boot_counter += 1
        self.last_seq = 0
        self.relays_energized = False
        self.trip_reason = "mcu_boot_safe_low"
        return self.boot_counter

    def send_frame(self, frame: str) -> bool:
        self.frames_received.append(frame.strip())
        parts = frame.strip().split(":")
        if not parts:
            self.miss_tick()
            self.last_ack = "ERR:EMPTY"
            return False

        cmd = parts[0].upper()
        if cmd == "KILL":
            if len(parts) >= 3:
                payload = f"KILL:{parts[1]}"
                expected = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
                if hmac.compare_digest(parts[2], expected):
                    self.relays_energized = False
                    self.trip_reason = "signed_kill_frame"
                    self.last_ack = "ACK:KILL"
                    return True
            self.relays_energized = False
            self.trip_reason = "kill_frame"
            self.last_ack = "ACK:KILL_FAILSAFE"
            return True

        # Support both HEARTBEAT:<seq>:<ts>:<sig> and HEARTBEAT:<boot>:<seq>:<ts>:<sig>
        if cmd == "HEARTBEAT" and len(parts) in (4, 5):
            if len(parts) == 4:
                seq_s, ts_s, sig = parts[1], parts[2], parts[3]
                payload = f"HEARTBEAT:{seq_s}:{ts_s}"
            else:
                boot_s, seq_s, ts_s, sig = parts[1], parts[2], parts[3], parts[4]
                if int(boot_s) < self.boot_counter:
                    self.miss_tick()
                    self.last_ack = "ERR:STALE_BOOT"
                    return False
                payload = f"HEARTBEAT:{boot_s}:{seq_s}:{ts_s}"

            expected = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
            if not hmac.compare_digest(sig, expected):
                self.miss_tick()
                self.last_ack = "ERR:BAD_SIG"
                return False
            seq = int(seq_s)
            if seq <= self.last_seq:
                self.miss_tick()
                self.last_ack = "ERR:REPLAY_SEQ"
                return False
            self.last_seq = seq
            self.missed_count = 0
            self.last_ack = f"ACK:{seq}"
            return True

        self.miss_tick()
        self.last_ack = "ERR:UNKNOWN"
        return False

    def miss_tick(self) -> None:
        self.missed_count += 1
        if self.missed_count >= self.max_missed:
            self.relays_energized = False
            self.trip_reason = f"missed_{self.missed_count}_heartbeats"


class PySerialWatchdogTransport(WatchdogTransport):
    """Real UART serial transport for hardware MCU watchdog requiring ACK verification."""

    def __init__(self, port: str, baudrate: int = 115200, require_ack: bool = True) -> None:
        import serial  # type: ignore

        self._ser = serial.Serial(port, baudrate=baudrate, timeout=0.5)
        self.require_ack = require_ack

    def send_frame(self, frame: str) -> bool:
        data = (frame.strip() + "\n").encode("ascii")
        self._ser.write(data)
        self._ser.flush()
        if self.require_ack:
            line = self._ser.readline().decode("ascii", errors="replace").strip()
            return line.startswith("ACK:")
        return True

    def miss_tick(self) -> None:
        return None


class HardwareWatchdog:
    """Signs periodic UART heartbeats and issues fail-safe relay cut-off frames."""

    def __init__(
        self,
        transport: Optional[WatchdogTransport] = None,
        secret: Optional[bytes] = None,
        max_missed: int = 3,
    ) -> None:
        if secret is not None:
            self._secret = secret
        else:
            env_sec = os.getenv("RA_ONE_WATCHDOG_SECRET", "").strip()
            self._secret = env_sec.encode("utf-8") if env_sec else secrets.token_bytes(32)
        self.transport: WatchdogTransport = transport or MockESP32Watchdog(self._secret, max_missed=max_missed)
        self._seq = 0
        self.armed = True
        self.consecutive_unacked = 0
        self.max_missed = max(1, int(max_missed))

    def build_heartbeat_frame(self, ts: Optional[int] = None) -> str:
        self._seq += 1
        stamp = int(ts if ts is not None else time.time())
        payload = f"HEARTBEAT:{self._seq}:{stamp}"
        sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        return f"{payload}:{sig}"

    def build_kill_frame(self, ts: Optional[int] = None) -> str:
        stamp = int(ts if ts is not None else time.time())
        payload = f"KILL:{stamp}"
        sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        return f"{payload}:{sig}"

    def pulse(self) -> bool:
        if not self.armed:
            return False
        frame = self.build_heartbeat_frame()
        acked = bool(self.transport.send_frame(frame))
        if acked:
            self.consecutive_unacked = 0
            return True
        self.consecutive_unacked += 1
        self.transport.miss_tick()
        if self.consecutive_unacked >= self.max_missed:
            self.emergency_cutoff()
        return False

    def record_missed_tick(self) -> None:
        self.consecutive_unacked += 1
        self.transport.miss_tick()

    def emergency_cutoff(self) -> None:
        self.armed = False
        self.transport.send_frame(self.build_kill_frame())


class ActuatorController:
    """Tracks physical GPIO/serial output states and enforces immediate fail-safe cut-off."""

    def __init__(self, watchdog: Optional[HardwareWatchdog] = None, safe_pin_states: Optional[dict[int, int]] = None) -> None:
        self.watchdog = watchdog
        self.gpio_states: dict[int, int] = {}
        self.safe_pin_states: dict[int, int] = dict(safe_pin_states or {})
        self.serial_log: list[dict[str, str]] = []
        self.cutoff_active = False

    def write_gpio(self, pin: int, value: int) -> dict[str, Any]:
        if self.cutoff_active:
            return {"ok": False, "error": "ActuatorController is in fail-safe cutoff state."}
        if self.watchdog is not None and not self.watchdog.armed:
            return {"ok": False, "error": "Hardware watchdog disarmed; refusing GPIO write."}
        clean_val = 1 if int(value) else 0
        self.gpio_states[int(pin)] = clean_val
        return {"ok": True, "pin": int(pin), "value": clean_val}

    def send_serial(self, port: str, payload: str) -> dict[str, Any]:
        if self.cutoff_active:
            return {"ok": False, "error": "ActuatorController is in fail-safe cutoff state."}
        if self.watchdog is not None and not self.watchdog.armed:
            return {"ok": False, "error": "Hardware watchdog disarmed; refusing serial write."}
        bounded = payload[:512]
        self.serial_log.append({"port": port, "payload": bounded})
        return {"ok": True, "port": port, "bytes_sent": len(bounded.encode("utf-8"))}

    def cut_all(self) -> dict[str, Any]:
        self.cutoff_active = True
        all_pins = sorted(set(self.gpio_states.keys()) | set(self.safe_pin_states.keys()))
        for pin in all_pins:
            self.gpio_states[pin] = 1 if int(self.safe_pin_states.get(pin, 0)) else 0
        if self.watchdog is not None:
            self.watchdog.emergency_cutoff()
        return {"cutoff": True, "pins_reset": all_pins}


def cut_actuators(controller: Optional[ActuatorController] = None, watchdog: Optional[HardwareWatchdog] = None) -> dict[str, Any]:
    """Fail-safe actuator de-energizer invoked by Supervisor; never falsely claims cutoff when unattached (D5)."""
    if controller is not None:
        return controller.cut_all()
    if watchdog is not None:
        watchdog.emergency_cutoff()
        return {"cutoff": True, "watchdog_disarmed": True, "pins_reset": []}
    return {"cutoff": False, "reason": "no_actuators_or_watchdog_attached", "pins_reset": []}
