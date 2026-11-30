/*
 * SPDX-FileCopyrightText: 2026 Waveshare
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Per-device HMAC key for the Momo voice server (NVS namespace "momo":
 * dev_secret, a 32-byte blob, and key_gen, a u8). The key never leaves this
 * module: callers get signatures, never the bytes, and nothing here logs it.
 */

#define MOMO_KEY_LEN 32
#define MOMO_NONCE_HEX_LEN 32
#define MOMO_SIG_HEX_LEN 64

/** Whether a key is stored; *gen gets its generation (may be NULL). */
bool momo_key_present(uint8_t *gen);

/**
 * Store a key from its hex form (exactly 64 hex chars) and generation.
 * The hex buffer is the caller's; wipe it after.
 */
esp_err_t momo_key_store_hex(const char *hex, uint8_t gen);

/** Erase the stored key. */
esp_err_t momo_key_forget(void);

/**
 * Sign one OTA request: fills ts (decimal unix seconds, with the server
 * clock correction applied), nonce (32 hex chars, fresh) and sig (64 hex
 * chars, HMAC-SHA256 over "momo-ota/v1\n" mac "\n" client_id "\n" ts "\n"
 * nonce). ESP_ERR_NOT_FOUND when no key is stored.
 */
esp_err_t momo_key_sign(const char *mac_lower, const char *client_id,
                        char ts[24], char nonce[MOMO_NONCE_HEX_LEN + 1],
                        char sig[MOMO_SIG_HEX_LEN + 1]);

/** Correct the signing clock from the server's time (unix ms). */
void momo_key_set_server_time_ms(int64_t server_time_ms);

#ifdef __cplusplus
}
#endif
