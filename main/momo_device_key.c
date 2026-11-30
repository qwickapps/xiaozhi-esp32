/*
 * SPDX-FileCopyrightText: 2026 Waveshare
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "momo_device_key.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#define NVS_NAMESPACE "momo"
#define NVS_KEY_SECRET "dev_secret"
#define NVS_KEY_GEN "key_gen"
#define SIGN_PREFIX "momo-ota/v1\n"

static const char *TAG = "momo_key";
// Seconds to add to the local clock when signing (from a 401's server_time).
static _Atomic int64_t s_clock_offset_s;

static esp_err_t load(uint8_t key[MOMO_KEY_LEN], uint8_t *gen)
{
    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    size_t len = MOMO_KEY_LEN;
    err = nvs_get_blob(handle, NVS_KEY_SECRET, key, &len);
    if (err == ESP_OK && len != MOMO_KEY_LEN) {
        err = ESP_ERR_INVALID_SIZE;
    }
    if (err == ESP_OK && gen != NULL) {
        *gen = 0;
        (void)nvs_get_u8(handle, NVS_KEY_GEN, gen);
    }
    nvs_close(handle);
    if (err != ESP_OK) {
        mbedtls_platform_zeroize(key, MOMO_KEY_LEN);
        return ESP_ERR_NOT_FOUND;
    }
    return ESP_OK;
}

bool momo_key_present(uint8_t *gen)
{
    uint8_t key[MOMO_KEY_LEN];
    const bool present = load(key, gen) == ESP_OK;
    mbedtls_platform_zeroize(key, sizeof(key));
    return present;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

esp_err_t momo_key_store_hex(const char *hex, uint8_t gen)
{
    if (hex == NULL || strlen(hex) != MOMO_KEY_LEN * 2) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t key[MOMO_KEY_LEN];
    for (size_t i = 0; i < MOMO_KEY_LEN; ++i) {
        const int hi = hex_value(hex[2 * i]);
        const int lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            mbedtls_platform_zeroize(key, sizeof(key));
            return ESP_ERR_INVALID_ARG;
        }
        key[i] = (uint8_t)((hi << 4) | lo);
    }
    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err == ESP_OK) {
        err = nvs_set_blob(handle, NVS_KEY_SECRET, key, sizeof(key));
        if (err == ESP_OK) {
            err = nvs_set_u8(handle, NVS_KEY_GEN, gen);
        }
        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }
        nvs_close(handle);
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Device key enrolled (gen %u)", gen);
    } else {
        ESP_LOGW(TAG, "Save device key failed: %s", esp_err_to_name(err));
    }
    return err;
}

esp_err_t momo_key_forget(void)
{
    nvs_handle_t handle = 0;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_erase_all(handle);
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    ESP_LOGI(TAG, "Device key forgotten");
    return err;
}

void momo_key_set_server_time_ms(int64_t server_time_ms)
{
    const int64_t offset = server_time_ms / 1000 - (int64_t)time(NULL);
    atomic_store(&s_clock_offset_s, offset);
    ESP_LOGW(TAG, "Signing clock corrected by %" PRId64 " s", offset);
}

static void to_hex(const uint8_t *bytes, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 0x0f];
    }
    out[2 * len] = '\0';
}

esp_err_t momo_key_sign(const char *mac_lower, const char *client_id,
                        char ts[24], char nonce[MOMO_NONCE_HEX_LEN + 1],
                        char sig[MOMO_SIG_HEX_LEN + 1])
{
    if (mac_lower == NULL || client_id == NULL || ts == NULL || nonce == NULL || sig == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t key[MOMO_KEY_LEN];
    if (load(key, NULL) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    const int64_t now = (int64_t)time(NULL) + atomic_load(&s_clock_offset_s);
    snprintf(ts, 24, "%" PRId64, now);
    uint8_t nonce_bytes[MOMO_NONCE_HEX_LEN / 2];
    esp_fill_random(nonce_bytes, sizeof(nonce_bytes));
    to_hex(nonce_bytes, sizeof(nonce_bytes), nonce);

    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    uint8_t mac[32];
    int rc = mbedtls_md_setup(&ctx, md, 1);
    if (rc == 0) {
        rc = mbedtls_md_hmac_starts(&ctx, key, sizeof(key));
    }
    const char *parts[] = {SIGN_PREFIX, mac_lower, "\n", client_id, "\n", ts, "\n", nonce};
    for (size_t i = 0; rc == 0 && i < sizeof(parts) / sizeof(parts[0]); ++i) {
        rc = mbedtls_md_hmac_update(&ctx, (const unsigned char *)parts[i], strlen(parts[i]));
    }
    if (rc == 0) {
        rc = mbedtls_md_hmac_finish(&ctx, mac);
    }
    mbedtls_md_free(&ctx);
    mbedtls_platform_zeroize(key, sizeof(key));
    if (rc != 0) {
        return ESP_FAIL;
    }
    to_hex(mac, sizeof(mac), sig);
    return ESP_OK;
}
