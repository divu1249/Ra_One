/*
 * Ra.One 2.0 External Hardware Watchdog Firmware (ESP32 Arduino)
 *
 * Security & Fail-Safe Guarantees:
 * 1. RELAY_PIN is immediately driven LOW (de-energized) before UART/NVS init.
 * 2. Persistent boot counter stored in ESP32 NVS (Preferences) prevents nonce/seq
 *    replay across MCU resets.
 * 3. Signed UART frames:
 *      HEARTBEAT:<boot>:<seq>:<ts>:<sig24>
 *      KILL:<ts>:<sig24>
 *    verified with HMAC-SHA256 using mbedTLS (built into ESP32 Arduino core).
 * 4. Missing >= MAX_MISSED_HEARTBEATS or WATCHDOG_TIMEOUT_MS forces RELAY_PIN LOW.
 */

#include <Arduino.h>
#include <Preferences.h>
#include "mbedtls/md.h"

static const int RELAY_PIN = 2;              // Active-HIGH relay driver; LOW = SAFE CUTOFF
static const unsigned long BAUD_RATE = 115200;
static const unsigned long HEARTBEAT_TIMEOUT_MS = 10000;
static const int MAX_MISSED_TICKS = 3;

// Provision shared key at compile/provision time via build flag -DRA_ONE_WATCHDOG_SECRET=\"...\"
#ifndef RA_ONE_WATCHDOG_SECRET
#define RA_ONE_WATCHDOG_SECRET "CHANGE_ME_BEFORE_FLASHING"
#endif

Preferences prefs;
uint32_t boot_counter = 1;
uint64_t last_seq = 0;
unsigned long last_heartbeat_ms = 0;
int missed_ticks = 0;
bool cutoff_latched = false;
String rx_buffer = "";

static String compute_hmac_prefix24(const String &payload) {
  byte hmac_out[32];
  const char *secret = RA_ONE_WATCHDOG_SECRET;
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, reinterpret_cast<const unsigned char *>(secret), strlen(secret));
  mbedtls_md_hmac_update(&ctx, reinterpret_cast<const unsigned char *>(payload.c_str()), payload.length());
  mbedtls_md_hmac_finish(&ctx, hmac_out);
  mbedtls_md_free(&ctx);

  char hex_buf[65];
  for (int i = 0; i < 32; i++) {
    sprintf(hex_buf + (i * 2), "%02x", hmac_out[i]);
  }
  hex_buf[24] = '\0';
  return String(hex_buf);
}

static bool constant_time_equals(const String &a, const String &b) {
  if (a.length() != b.length()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); i++) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

static void force_safe_cutoff(const char *reason) {
  digitalWrite(RELAY_PIN, LOW);
  cutoff_latched = true;
  Serial.print("ERR:CUTOFF:");
  Serial.println(reason);
}

static void handle_frame(const String &raw) {
  String line = raw;
  line.trim();
  if (line.length() == 0) return;

  if (line.startsWith("KILL:")) {
    int c1 = line.indexOf(':');
    int c2 = line.indexOf(':', c1 + 1);
    if (c2 > c1) {
      String ts_str = line.substring(c1 + 1, c2);
      String sig = line.substring(c2 + 1);
      String expected = compute_hmac_prefix24("KILL:" + ts_str);
      if (constant_time_equals(sig, expected)) {
        force_safe_cutoff("SIGNED_KILL");
        Serial.println("ACK:KILL");
        return;
      }
    }
    force_safe_cutoff("UNVERIFIED_KILL_FAILSAFE");
    return;
  }

  if (cutoff_latched) {
    Serial.println("ERR:LATCHED");
    return;
  }

  if (line.startsWith("HEARTBEAT:")) {
    // Expected: HEARTBEAT:<boot>:<seq>:<ts>:<sig24>
    int p1 = line.indexOf(':');
    int p2 = line.indexOf(':', p1 + 1);
    int p3 = line.indexOf(':', p2 + 1);
    int p4 = line.indexOf(':', p3 + 1);
    if (p1 < 0 || p2 < 0 || p3 < 0 || p4 < 0) {
      missed_ticks++;
      Serial.println("ERR:MALFORMED");
      return;
    }

    uint32_t frame_boot = static_cast<uint32_t>(line.substring(p1 + 1, p2).toInt());
    uint64_t frame_seq = static_cast<uint64_t>(strtoull(line.substring(p2 + 1, p3).c_str(), nullptr, 10));
    String ts_str = line.substring(p3 + 1, p4);
    String sig = line.substring(p4 + 1);

    if (frame_boot != boot_counter) {
      missed_ticks++;
      Serial.print("ERR:BOOT_MISMATCH:");
      Serial.println(boot_counter);
      return;
    }
    if (frame_seq <= last_seq) {
      missed_ticks++;
      Serial.println("ERR:REPLAY_SEQ");
      return;
    }

    String payload = "HEARTBEAT:" + String(frame_boot) + ":" + String(frame_seq) + ":" + ts_str;
    String expected = compute_hmac_prefix24(payload);
    if (!constant_time_equals(sig, expected)) {
      missed_ticks++;
      Serial.println("ERR:BAD_SIG");
      return;
    }

    last_seq = frame_seq;
    last_heartbeat_ms = millis();
    missed_ticks = 0;
    digitalWrite(RELAY_PIN, HIGH);
    Serial.print("ACK:");
    Serial.println(frame_seq);
    return;
  }

  Serial.println("ERR:UNKNOWN_CMD");
}

void setup() {
  // Force safe relay state FIRST before UART or NVS initialization
  pinMode(RELAY_PIN, OUTPUT);
  digitalWrite(RELAY_PIN, LOW);

  Serial.begin(BAUD_RATE);
  prefs.begin("raone_wd", false);
  boot_counter = prefs.getUInt("boot_cnt", 0) + 1;
  prefs.putUInt("boot_cnt", boot_counter);
  prefs.end();

  last_heartbeat_ms = millis();
  Serial.print("READY:BOOT=");
  Serial.println(boot_counter);
}

void loop() {
  while (Serial.available() > 0) {
    char ch = static_cast<char>(Serial.read());
    if (ch == '\n' || ch == '\r') {
      if (rx_buffer.length() > 0) {
        handle_frame(rx_buffer);
        rx_buffer = "";
      }
    } else if (rx_buffer.length() < 256) {
      rx_buffer += ch;
    }
  }

  unsigned long now = millis();
  if (!cutoff_latched && (now - last_heartbeat_ms) > HEARTBEAT_TIMEOUT_MS) {
    missed_ticks++;
    last_heartbeat_ms = now;
    if (missed_ticks >= MAX_MISSED_TICKS) {
      force_safe_cutoff("HEARTBEAT_TIMEOUT");
    }
  }
}
