# ESP32 Hardware Watchdog Firmware

**Verification Status:** Firmware source written (`esp32_watchdog.ino`); **untested on physical ESP32 hardware** in this container environment (validated conceptually alongside `HardwareWatchdog` / `MockESP32Watchdog` protocol tests).

## Safety Design
- `RELAY_PIN` (GPIO 2 by default) is configured `OUTPUT` and driven `LOW` immediately at the top of `setup()`.
- An NVS (`Preferences`) monotonic `boot_counter` increments on every MCU power cycle or reset, preventing replay of captured `HEARTBEAT` frames across MCU reboots.
- Every `HEARTBEAT:<boot>:<seq>:<ts>:<sig24>` and `KILL:<ts>:<sig24>` frame is HMAC-SHA256 verified via `mbedtls` in constant time.
- If `MAX_MISSED_TICKS` (`3` x `10s`) expires or a valid `KILL` arrives, `RELAY_PIN` is latched `LOW` until physical power reset.

## Wiring Guide
- `ESP32 GPIO 2` -> Opto-isolated relay / MOSFET gate driver (`1kΩ` series resistor + `10kΩ` pull-down to `GND` so relay stays OFF during boot/tri-state).
- `ESP32 GND` -> Common power supply `GND`.
- `USB/UART` (`/dev/ttyUSB0` or `/dev/ttyACM0`, `115200 8N1`) -> Dedicated Supervisor host only (never mounted inside agent container).

## Build & Flash (PlatformIO / Arduino CLI)
```bash
arduino-cli compile --fqbn esp32:esp32:esp32 \
  --build-property "build.extra_flags=-DRA_ONE_WATCHDOG_SECRET=\"$(cat /run/secrets/watchdog_secret)\"" \
  firmware/esp32_watchdog
arduino-cli upload -p /dev/ttyUSB0 --fqbn esp32:esp32:esp32 firmware/esp32_watchdog
```
