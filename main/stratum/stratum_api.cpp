/******************************************************************************
 *  *
 * References:
 *  1. Stratum Protocol - https://reference.cash/mining/stratum-protocol
 *****************************************************************************/

#include <cstddef>

#include "esp_timer.h" // new

#include "stratum_api.h" // Assumes that types like StratumApiV1Message,
                         // mining_notify, STRATUM_ID_SUBSCRIBE, etc., are defined here.
#include "ArduinoJson.h"
#include "psram_allocator.h"

#include "esp_log.h"
#include "esp_ota_ops.h"
#include "lwip/sockets.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_timer.h" // new


#include "macros.h"

// The logging tag for ESP logging.
static const char *TAG = "stratum_api";

// Raw mining mode expects the exact 76 bytes of a Bitcoin-style header before
// the nonce: version (4) || prevhash (32) || middle field (32) || ntime (4) || nbits (4).
static bool isValidRawHeaderHex(const char *hex)
{
    if (hex == NULL || strlen(hex) != RAW_HEADER_SIZE * 2) {
        return false;
    }

    for (size_t i = 0; i < RAW_HEADER_SIZE * 2; ++i) {
        const char c = hex[i];
        const bool is_hex = (c >= '0' && c <= '9') ||
                            (c >= 'a' && c <= 'f') ||
                            (c >= 'A' && c <= 'F');
        if (!is_hex) {
            return false;
        }
    }

    return true;
}

StratumApi::StratumApi() : m_len(0), m_send_uid(1)
{
    m_buffer = (char *) MALLOC(BIG_BUFFER_SIZE);
    m_requestBuffer = (char *) MALLOC(BUFFER_SIZE);
    clearBuffer();
}

StratumApi::~StratumApi()
{
    safe_free(m_buffer);
    safe_free(m_requestBuffer);
}

uint8_t StratumApi::hex2val(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    } else if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    } else if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    } else {
        return 0;
    }
}

size_t StratumApi::hex2bin(const char *hex, uint8_t *bin, size_t bin_len)
{
    size_t len = 0;
    while (*hex && len < bin_len) {
        bin[len] = hex2val(*hex++) << 4;
        if (!*hex) {
            len++;
            break;
        }
        bin[len++] |= hex2val(*hex++);
    }
    return len;
}

void StratumApi::debugTx(const char *msg)
{
    const char *newline = strchr(msg, '\n');
    if (newline != NULL) {
        ESP_LOGI(TAG, "tx: %.*s", (int) (newline - msg), msg);
    } else {
        ESP_LOGI(TAG, "tx: %s", msg);
    }
}

//--------------------------------------------------------------------
// receiveJsonRpcLine()
//--------------------------------------------------------------------
// Accumulates data from the given socket until a newline is found.
// Returns a dynamically allocated line (caller must free the returned memory).
//--------------------------------------------------------------------
void StratumApi::resetBuffer()
{
    m_len = 0;
    m_buffer[0] = '\0';
}

char *StratumApi::receiveJsonRpcLine(StratumTransport *transport)
{
    // This function blocks until either:
    // - a full line (terminated by '\n') is available and returned, or
    // - an error/EOF occurs and NULL is returned.

    for (;;) {
        // Check if we already have a complete line in the buffer.
        char *newline_ptr = strchr(m_buffer, '\n');
        if (newline_ptr != NULL) {
            // Compute line length up to '\n'.
            size_t line_length = static_cast<size_t>(newline_ptr - m_buffer);

            // Handle optional '\r' before '\n' (CRLF).
            if (line_length > 0 && m_buffer[line_length - 1] == '\r') {
                line_length--;
            }

            // Allocate memory for the line (without newline / CR).
            char *line = (char *)MALLOC(line_length + 1);
            if (line == NULL) {
                ESP_LOGE(TAG, "Failed to allocate memory for line. Flushing buffer.");
                resetBuffer();
                return NULL;
            }

            // Copy the line and null-terminate it.
            if (line_length > 0) {
                memcpy(line, m_buffer, line_length);
            }
            line[line_length] = '\0';

            // Remove the consumed line (including the '\n') from the buffer.
            size_t consumed = static_cast<size_t>(newline_ptr - m_buffer) + 1; // include '\n'
            size_t remaining = m_len - consumed;
            if (remaining > 0) {
                memmove(m_buffer, m_buffer + consumed, remaining);
            }

            m_len = remaining;
            m_buffer[m_len] = '\0';

            return line;
        }

        // No newline in buffer yet → need to read more data.
        if (m_len >= BIG_BUFFER_SIZE - 1) {
            ESP_LOGE(TAG, "Buffer full without newline. Flushing buffer.");
            resetBuffer();
            return NULL;
        }

        int available = BIG_BUFFER_SIZE - static_cast<int>(m_len) - 1; // reserve space for '\0'
        int nbytes = transport->recv(m_buffer + m_len, available);

        if (nbytes < 0) {
            // Error on recv
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                // Timeout / no data right now.
                if (!transport->isConnected()) {
                    ESP_LOGE(TAG, "Socket is not connected anymore.");
                    resetBuffer();
                    return NULL;
                }

                ESP_LOGD(TAG, "No data available yet, socket still connected.");
                // Avoid busy-looping and burning CPU.
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            } else {
                ESP_LOGE(TAG, "Error in recv: %s", strerror(errno));
                resetBuffer();
                return NULL;
            }
        } else if (nbytes == 0) {
            // Remote side closed the connection.
            ESP_LOGI(TAG, "Remote closed the connection.");
            resetBuffer();
            return NULL;
        }

        // We received some data; append it to the buffer.
        m_len += static_cast<size_t>(nbytes);
        m_buffer[m_len] = '\0';
    }
}


bool StratumApi::parseMethods(JsonDocument &doc, const char *method_str, StratumApiV1Message *message)
{
    message->method = STRATUM_UNKNOWN;

    if (strcmp(method_str, "mining.notify") == 0) {
        message->method = MINING_NOTIFY;
    } else if (strcmp(method_str, "mining.set_difficulty") == 0) {
        message->method = MINING_SET_DIFFICULTY;
    } else if (strcmp(method_str, "mining.set_version_mask") == 0) {
        message->method = MINING_SET_VERSION_MASK;
    } else if (strcmp(method_str, "client.reconnect") == 0) {
        message->method = CLIENT_RECONNECT;
    } else if (strcmp(method_str, "mining.set_extranonce") == 0) {
        message->method = MINING_SET_EXTRANONCE;
    } else {
        ESP_LOGI(TAG, "Unhandled method in stratum message: %s", method_str);
        return false;
    }

    switch (message->method) {
    case MINING_NOTIFY: {
        const int64_t notify_time_us = esp_timer_get_time(); // new 

        ESP_LOGI(TAG, "mining notify");
        
        // CALLOC is important here because freeMiningNotify() may be called
        // while only some fields have been initialized.
        mining_notify *new_work = (mining_notify *) CALLOC(1, sizeof(mining_notify));

        if (new_work == NULL) {
            ESP_LOGE(TAG, "Failed to allocate mining_notify");
            return false;
        }

        new_work->timing_notify_us = notify_time_us; // new 

        JsonArray params = doc["params"].as<JsonArray>();

        // -----------------------------------------------------------------
        // Raw-header mode
        // -----------------------------------------------------------------
        // Format:
        // {
        //   "id": null,
        //   "method": "mining.notify",
        //   "params": ["<job_id>", "<152 hex chars = 76 bytes>", true]
        // }
        //
        // The 76 bytes are the exact header bytes before the 4-byte nonce:
        //   [0..3]   version
        //   [4..35]  prevhash / arbitrary bytes
        //   [36..67] merkle-root field / arbitrary bytes
        //   [68..71] ntime / arbitrary bytes
        //   [72..75] nbits / arbitrary bytes
        //
        // No coinbase or Merkle-root calculation is performed here.
        if (params.size() == 3) {
            const char *job_id = params[0].as<const char *>();
            const char *raw_header_hex = params[1].as<const char *>();

            if (job_id == NULL || !isValidRawHeaderHex(raw_header_hex)) {
                ESP_LOGE(TAG, "Invalid raw mining.notify: expected job id and exactly %d hex characters",
                         RAW_HEADER_SIZE * 2);
                freeMiningNotify(new_work);
                safe_free(new_work);
                return false;
            }

            new_work->job_id = strdup(job_id);
            if (new_work->job_id == NULL) {
                ESP_LOGE(TAG, "Failed to allocate raw job id");
                freeMiningNotify(new_work);
                safe_free(new_work);
                return false;
            }

            new_work->raw_header_mode = true;

            const size_t converted =
                hex2bin(raw_header_hex, new_work->raw_header, RAW_HEADER_SIZE);
            if (converted != RAW_HEADER_SIZE) {
                ESP_LOGE(TAG, "Failed to decode complete raw header");
                freeMiningNotify(new_work);
                safe_free(new_work);
                return false;
            }

            // Keep these legacy fields populated because other parts of the
            // current V1 job code still read them. memcpy preserves the exact
            // serialized bytes on the ESP32's little-endian representation.
            memcpy(&new_work->version, new_work->raw_header + 0, 4);
            memcpy(new_work->_prev_block_hash, new_work->raw_header + 4, HASH_SIZE);
            memcpy(&new_work->ntime, new_work->raw_header + 68, 4);
            memcpy(&new_work->target, new_work->raw_header + 72, 4);

            // create_job_mining_notify() currently strdup()s these fields, so
            // give it valid empty strings even though raw mode never uses them.
            new_work->coinbase_1 = strdup("");
            new_work->coinbase_2 = strdup("");
            if (new_work->coinbase_1 == NULL || new_work->coinbase_2 == NULL) {
                ESP_LOGE(TAG, "Failed to allocate raw-mode compatibility strings");
                freeMiningNotify(new_work);
                safe_free(new_work);
                return false;
            }

            new_work->n_merkle_branches = 0;

            message->mining_notification = new_work;
            message->should_abandon_work = params[2].as<bool>();

            ESP_LOGI(TAG, "Received raw 76-byte header for job %s", new_work->job_id);
            ESP_LOG_BUFFER_HEX_LEVEL(TAG, new_work->raw_header, RAW_HEADER_SIZE, ESP_LOG_INFO);
            break;
        }

        // -----------------------------------------------------------------
        // Normal Stratum V1 mining.notify
        // -----------------------------------------------------------------
        // Preserve the existing standard path unchanged. A normal notify has:
        // job_id, prevhash, coinbase1, coinbase2, merkle branches, version,
        // nbits, ntime, clean_jobs.
        if (params.size() < 9) {
            ESP_LOGE(TAG, "Invalid mining.notify: expected either 3 raw-mode params or at least 9 standard params");
            freeMiningNotify(new_work);
            safe_free(new_work);
            return false;
        }

        new_work->raw_header_mode = false;

        const char *job_id = params[0].as<const char *>();
        const char *prevhash = params[1].as<const char *>();
        const char *coinbase_1 = params[2].as<const char *>();
        const char *coinbase_2 = params[3].as<const char *>();
        const char *version = params[5].as<const char *>();
        const char *target = params[6].as<const char *>();
        const char *ntime = params[7].as<const char *>();

        if (job_id == NULL || prevhash == NULL || coinbase_1 == NULL || coinbase_2 == NULL ||
            version == NULL || target == NULL || ntime == NULL) {
            ESP_LOGE(TAG, "Invalid standard mining.notify: missing required string field");
            freeMiningNotify(new_work);
            safe_free(new_work);
            return false;
        }

        new_work->job_id = strdup(job_id);
        new_work->coinbase_1 = strdup(coinbase_1);
        new_work->coinbase_2 = strdup(coinbase_2);

        if (new_work->job_id == NULL || new_work->coinbase_1 == NULL || new_work->coinbase_2 == NULL) {
            ESP_LOGE(TAG, "Failed to allocate standard mining.notify strings");
            freeMiningNotify(new_work);
            safe_free(new_work);
            return false;
        }

        hex2bin(prevhash, new_work->_prev_block_hash, HASH_SIZE);

        JsonArray merkle_branch = params[4].as<JsonArray>();
        new_work->n_merkle_branches = merkle_branch.size();
        if (new_work->n_merkle_branches > MAX_MERKLE_BRANCHES) {
            ESP_LOGE(TAG, "Too many Merkle branches.");
            freeMiningNotify(new_work);
            safe_free(new_work);
            return false;
        }

        for (size_t i = 0; i < new_work->n_merkle_branches; i++) {
            const char *branch = merkle_branch[i].as<const char *>();
            if (branch == NULL) {
                ESP_LOGE(TAG, "Invalid Merkle branch at index %u", (unsigned) i);
                freeMiningNotify(new_work);
                safe_free(new_work);
                return false;
            }
            hex2bin(branch, new_work->_merkle_branches[i], HASH_SIZE);
        }

        new_work->version = strtoul(version, NULL, 16);
        new_work->target = strtoul(target, NULL, 16);
        new_work->ntime = strtoul(ntime, NULL, 16);

        message->mining_notification = new_work;
        message->should_abandon_work = params[params.size() - 1].as<bool>();
        break;
    }
    case MINING_SET_DIFFICULTY:
        message->new_difficulty = doc["params"][0].as<uint32_t>();
        break;
    case MINING_SET_VERSION_MASK:
        message->version_mask = strtoul(doc["params"][0].as<const char *>(), NULL, 16);
        break;
    case MINING_SET_EXTRANONCE: {
        ESP_LOGI(TAG, "mining.set_extranonce");

        // format:
        // {"id": null, "method": "mining.set_extranonce", "params": ["<new_extranonce1>", <extranonce2_size>]}
        JsonArray params = doc["params"].as<JsonArray>();

        if (params.size() < 2) {
            ESP_LOGE(TAG, "Invalid result array for subscribe.");
            return false;
        }
        message->extranonce_2_len = params[1].as<int>();

        const char *extranonce_str = params[0].as<const char *>();
        if (!extranonce_str) {
            ESP_LOGE(TAG, "extranonce is null");
            return false;
        }
        message->extranonce_str = strdup(extranonce_str);

        ESP_LOGI(TAG, "extranonce_str: %s", message->extranonce_str);
        ESP_LOGI(TAG, "extranonce_2_len: %d", message->extranonce_2_len);
        break;
    }
    default:
        break;
    }

    // ESP_LOGI(TAG, "allocs: %d, deallocs: %d, reallocs: %d", allocs, deallocs, reallocs);
    return true;
}

bool StratumApi::parseResult(JsonDocument &doc) {
    JsonVariant result_json = doc["result"];
    JsonVariant error_json = doc["error"];

    if (!error_json.isNull()) {
        return false;
    }

    if (!result_json.isNull()) {
        return result_json.is<bool>() ? result_json.as<bool>() : false;
    }

    return false;
}

bool StratumApi::parseResponses(JsonDocument &doc, StratumApiV1Message *message)
{
    message->method = STRATUM_RESULT;
    message->response_success = parseResult(doc);
    return true;
}

bool StratumApi::parseSetupResponses(JsonDocument &doc, StratumApiV1Message *message)
{
    // first messages are responses to our mining setup requests
    message->method = STRATUM_UNKNOWN;

    JsonVariant result_json = doc["result"];

    switch (message->message_id) {
    case STRATUM_ID_SUBSCRIBE: {
        message->method = STRATUM_RESULT_SUBSCRIBE;

        JsonArray result_arr = result_json.as<JsonArray>();
        if (result_arr.size() < 3) {
            ESP_LOGE(TAG, "Invalid result array for subscribe.");
            return false;
        }
        message->extranonce_2_len = result_arr[2].as<int>();

        const char *extranonce_str = result_arr[1].as<const char *>();
        if (!extranonce_str) {
            ESP_LOGE(TAG, "extranonce is null");
            return false;
        }
        message->extranonce_str = strdup(extranonce_str);

        ESP_LOGI(TAG, "extranonce_str: %s", message->extranonce_str);
        ESP_LOGI(TAG, "extranonce_2_len: %d", message->extranonce_2_len);
        break;
    }
    case STRATUM_ID_CONFIGURE: {
        message->method = STRATUM_RESULT_VERSION_MASK;

        const char *mask = result_json["version-rolling.mask"].as<const char *>();
        if (!mask) {
            return false;
        }
        message->version_mask = strtoul(mask, NULL, 16);
        ESP_LOGI(TAG, "Set version mask: %08lx", message->version_mask);
        break;
    }
    case STRATUM_ID_AUTHORIZE: {
        message->method = STRATUM_RESULT_SETUP;
        message->response_success = parseResult(doc);
        break;
    }
    case STRATUM_ID_SUGGEST_DIFFICULTY: {
        message->method = STRATUM_RESULT_SETUP;
        message->response_success = parseResult(doc);
        break;
    }
    case STRATUM_ID_EXTRANONCE_SUBSCRIBE: {
        message->method = STRATUM_RESULT_SETUP;
        message->response_success = parseResult(doc);
        break;
    }
    default:
        ESP_LOGW(TAG, "unhandled ID");
        return false;
    }
    return true;
}

bool StratumApi::parse(StratumApiV1Message *message, const char *stratum_json)
{
    PSRAMAllocator allocator;
    JsonDocument doc(&allocator);

    // Deserialize JSON
    DeserializationError error = deserializeJson(doc, stratum_json);
    if (error) {
        ESP_LOGE(TAG, "Unable to parse JSON: %s", error.c_str());
        return false;
    }

    return parse(message, doc);
}

bool StratumApi::parse(StratumApiV1Message *message, JsonDocument &doc)
{
    // Extract message ID
    message->message_id = doc["id"].is<int>() ? doc["id"].as<int>() : -1;

    // Extract method
    const char *method_str = doc["method"].as<const char *>();

    if (method_str) {
        return parseMethods(doc, method_str, message);
    } else {
        if (message->message_id <= STRATUM_LAST_SETUP_ID) {
            return parseSetupResponses(doc, message);
        }
        return parseResponses(doc, message);
    }
}

//--------------------------------------------------------------------
// freeMiningNotify()
//--------------------------------------------------------------------
void StratumApi::freeMiningNotify(mining_notify *params)
{
    // nothing to free
    if (!params) {
        return;
    }
    safe_free(params->job_id);
    safe_free(params->coinbase_1);
    safe_free(params->coinbase_2);
}

//--------------------------------------------------------------------
// send()
//--------------------------------------------------------------------
bool StratumApi::send(StratumTransport *transport, const char *message)
{
    // debugTx(message);

    if (!transport->isConnected()) {
        ESP_LOGI(TAG, "Socket not connected. Cannot send message.");
        return false;
    }

    const char *p = message;
    size_t remaining = strlen(message);

    while (remaining > 0) {
        int n = transport->send(p, remaining);
        if (n > 0) {
            p += n;
            remaining -= (size_t)n;
            continue;
        }

        // n == 0 means "no progress"; treat like a retryable condition.
        if (n == 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

        ESP_LOGE(TAG, "Error writing to socket: %s", strerror(errno));
        return false;
    }
    return true;
}

//--------------------------------------------------------------------
// subscribe()
//--------------------------------------------------------------------
bool StratumApi::subscribe(StratumTransport *transport, const char *device, const char *asic)
{
    const esp_app_desc_t *app_desc = esp_app_get_description();
    const char *version = app_desc->version;
    snprintf(m_requestBuffer, BUFFER_SIZE, "{\"id\": %d, \"method\": \"mining.subscribe\", \"params\": [\"%s/%s/%s\"]}\n",
             m_send_uid++, device, asic, version);

    return send(transport, m_requestBuffer);
}

//--------------------------------------------------------------------
// subscribe()
//--------------------------------------------------------------------
bool StratumApi::entranonceSubscribe(StratumTransport *transport)
{
    const esp_app_desc_t *app_desc = esp_app_get_description();
    const char *version = app_desc->version;
    snprintf(m_requestBuffer, BUFFER_SIZE, "{\"id\": %d, \"method\": \"mining.extranonce.subscribe\", \"params\": []}\n",
        m_send_uid++);

    return send(transport, m_requestBuffer);
}

//--------------------------------------------------------------------
// suggestDifficulty()
//--------------------------------------------------------------------
bool StratumApi::suggestDifficulty(StratumTransport *transport, uint32_t difficulty)
{
    snprintf(m_requestBuffer, BUFFER_SIZE, "{\"id\": %d, \"method\": \"mining.suggest_difficulty\", \"params\": [%ld]}\n",
             m_send_uid++, difficulty);

    return send(transport, m_requestBuffer);
}

//--------------------------------------------------------------------
// authenticate()
//--------------------------------------------------------------------
bool StratumApi::authenticate(StratumTransport *transport, const char *username, const char *pass)
{
    snprintf(m_requestBuffer, BUFFER_SIZE, "{\"id\": %d, \"method\": \"mining.authorize\", \"params\": [\"%s\", \"%s\"]}\n",
             m_send_uid++, username, pass);

    return send(transport, m_requestBuffer);
}

//--------------------------------------------------------------------
// submitShare()
//--------------------------------------------------------------------
bool StratumApi::submitShare( // new major changes
    StratumTransport *transport,
    const char *username,
    const char *jobid,
    const char *extranonce_2,
    uint32_t ntime,
    uint32_t nonce,
    uint32_t version)
{
    static uint64_t submit_count = 0;
    static uint64_t total_format_us = 0;
    static uint64_t total_send_us = 0;

    int64_t format_start = esp_timer_get_time();

    snprintf(
        m_requestBuffer,
        BUFFER_SIZE,
        "{\"id\": %d, \"method\": \"mining.submit\", "
        "\"params\": [\"%s\", \"%s\", \"%s\", \"%08lx\", \"%08lx\", \"%08lx\"]}\n",
        m_send_uid++,
        username,
        jobid,
        extranonce_2,
        ntime,
        nonce,
        version
    );

    total_format_us += esp_timer_get_time() - format_start;

    int64_t send_start = esp_timer_get_time();

    bool result = send(transport, m_requestBuffer);

    total_send_us += esp_timer_get_time() - send_start;

    submit_count++;

    if (submit_count % 1000 == 0) {
        ESP_LOGI(
            TAG,
            "SUBMIT PROFILE: format=%llu us, send=%llu us",
            total_format_us / submit_count,
            total_send_us / submit_count
        );
    }

    return result;
}

size_t StratumApi::formatSubmitShare( // new
    char *dst,
    size_t dst_size,
    const char *username,
    const char *jobid,
    const char *extranonce_2,
    uint32_t ntime,
    uint32_t nonce,
    uint32_t version)
{
    if (dst == nullptr || dst_size == 0) {
        return 0;
    }

    int written = snprintf(
        dst,
        dst_size,
        "{\"id\": %d, \"method\": \"mining.submit\", "
        "\"params\": [\"%s\", \"%s\", \"%s\", \"%08lx\", \"%08lx\", \"%08lx\"]}\n",
        m_send_uid++,
        username,
        jobid,
        extranonce_2,
        ntime,
        nonce,
        version
    );

    if (written < 0 || static_cast<size_t>(written) >= dst_size) {
        return 0;
    }

    return static_cast<size_t>(written);
}


bool StratumApi::sendRaw(StratumTransport *transport, const char *message) // new
{
    return send(transport, message);
}

//--------------------------------------------------------------------
// configureVersionRolling()
//--------------------------------------------------------------------
bool StratumApi::configureVersionRolling(StratumTransport *transport)
{
    snprintf(m_requestBuffer, BUFFER_SIZE,
             "{\"id\": %d, \"method\": \"mining.configure\", \"params\": [[\"version-rolling\"], {\"version-rolling.mask\": "
             "\"1fffe000\"}]}\n",
             m_send_uid++);

    return send(transport, m_requestBuffer);
}

//--------------------------------------------------------------------
// resetUid()
//--------------------------------------------------------------------
void StratumApi::resetUid()
{
    ESP_LOGI(TAG, "Resetting stratum uid");
    m_send_uid = 1;
}

//--------------------------------------------------------------------
// clearBuffer()
//--------------------------------------------------------------------
void StratumApi::clearBuffer()
{
    memset(m_buffer, 0, BIG_BUFFER_SIZE);
    m_len = 0;
}
