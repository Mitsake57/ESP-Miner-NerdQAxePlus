
#include "job_timing.h"

#include <cstring>
#include <pthread.h>

#include "esp_log.h"

#define ENABLE_JOB_TIMING_LOGS 0

namespace job_timing {

static constexpr int SLOT_COUNT = 32;
static const char *TAG = "job_timing";

static Sample samples[SLOT_COUNT]{};
static int next_slot = 0;

static pthread_mutex_t timing_mutex = PTHREAD_MUTEX_INITIALIZER;

static Sample *find_sample(int pool, const char *job_id)
{
    if (!job_id) return nullptr;

    // Search newest first.
    for (int i = 0; i < SLOT_COUNT; ++i) {
        int index = (next_slot - 1 - i + SLOT_COUNT)
                    % SLOT_COUNT;

        Sample &s = samples[index];

        if (s.notify_us != 0 &&
            s.pool == pool &&
            strcmp(s.job_id, job_id) == 0) {
            return &s;
        }
    }

    return nullptr;
}

static bool matching_extranonce(
    const Sample *s, const char *extranonce2)
{
    return s && extranonce2 &&
           strcmp(s->extranonce2, extranonce2) == 0;
}

void notify(int pool, const char *job_id, int64_t time_us)
{
    if (!job_id || !time_us ||
        strlen(job_id) >= sizeof(samples[0].job_id)) {
        return;
    }

    pthread_mutex_lock(&timing_mutex);

    Sample &s = samples[next_slot];
    s = Sample{};

    s.pool = pool;
    s.asic_job_id = -1;
    s.notify_us = time_us;

    strcpy(s.job_id, job_id);

    next_slot = (next_slot + 1) % SLOT_COUNT;

    pthread_mutex_unlock(&timing_mutex);
}

bool begin_build(int pool, const char *job_id, int64_t time_us)
{
    pthread_mutex_lock(&timing_mutex);

    Sample *s = find_sample(pool, job_id);

    bool selected = s && !s->claimed && !s->done;

    if (selected) {
        s->claimed = true;
        s->build_start_us = time_us;
    }

    pthread_mutex_unlock(&timing_mutex);
    return selected;
}

void cancel_build(int pool, const char *job_id)
{
    pthread_mutex_lock(&timing_mutex);

    Sample *s = find_sample(pool, job_id);

    if (s && !s->built) {
        s->claimed = false;
        s->build_start_us = 0;
    }

    pthread_mutex_unlock(&timing_mutex);
}

void end_build(int pool, const char *job_id,
               const char *extranonce2, int64_t time_us)
{
    pthread_mutex_lock(&timing_mutex);

    Sample *s = find_sample(pool, job_id);

    if (s && s->claimed && !s->built && extranonce2 &&
        strlen(extranonce2) < sizeof(s->extranonce2)) {

        strcpy(s->extranonce2, extranonce2);
        s->build_end_us = time_us;
        s->built = true;
    }

    pthread_mutex_unlock(&timing_mutex);
}

void begin_send(int pool, const char *job_id,
                const char *extranonce2, int64_t time_us)
{
    pthread_mutex_lock(&timing_mutex);

    Sample *s = find_sample(pool, job_id);

    if (s && s->built && !s->sent &&
        matching_extranonce(s, extranonce2)) {
        s->send_start_us = time_us;
    }

    pthread_mutex_unlock(&timing_mutex);
}

void end_send(int pool, const char *job_id,
              const char *extranonce2, int asic_job_id,
              int64_t time_us)
{
    pthread_mutex_lock(&timing_mutex);

    Sample *s = find_sample(pool, job_id);

    if (s && s->built && !s->sent && s->send_start_us &&
        matching_extranonce(s, extranonce2) &&
        asic_job_id >= 0) {

        s->send_end_us = time_us;
        s->asic_job_id = asic_job_id;
        s->sent = true;
    }

    pthread_mutex_unlock(&timing_mutex);
}

bool complete(int pool, const char *job_id,
              const char *extranonce2, int asic_job_id,
              int64_t result_us, int64_t submit_us,
              Sample *output)
{
    if (!output) return false;

    pthread_mutex_lock(&timing_mutex);

    Sample *s = find_sample(pool, job_id);

    bool matched =
        s && s->sent && !s->done &&
        s->asic_job_id == asic_job_id &&
        matching_extranonce(s, extranonce2);

    if (matched) {
        s->first_result_us = result_us;
        s->submit_us = submit_us;
        s->done = true;

        // Copy before releasing the mutex.
        *output = *s;
    }

    pthread_mutex_unlock(&timing_mutex);
    return matched;
}

void print(const Sample &s)
{
    auto ms = [](int64_t start, int64_t end) -> double {
        return static_cast<double>(end - start) / 1000.0;
    };

    #if ENABLE_JOB_TIMING_LOGS
        ESP_LOGI(TAG, "========== JOB TIMING ==========");
        ESP_LOGI(TAG, "Stratum job: %s", s.job_id);
        ESP_LOGI(TAG, "ASIC job ID: %d", s.asic_job_id);

        ESP_LOGI(TAG, "Notify -> build:     %.3f ms",
                ms(s.notify_us, s.build_start_us));

        ESP_LOGI(TAG, "Job construction:    %.3f ms",
                ms(s.build_start_us, s.build_end_us));

        ESP_LOGI(TAG, "Build -> send:       %.3f ms",
                ms(s.build_end_us, s.send_start_us));

        ESP_LOGI(TAG, "sendWork duration:   %.3f ms",
                ms(s.send_start_us, s.send_end_us));

        ESP_LOGI(TAG, "Send -> first share: %.3f ms",
                ms(s.send_end_us, s.first_result_us));

        ESP_LOGI(TAG, "Result -> submit:    %.3f ms",
                ms(s.first_result_us, s.submit_us));

        ESP_LOGI(TAG, "-------------------------------");

        ESP_LOGI(TAG, "TOTAL:               %.3f ms",
                ms(s.notify_us, s.submit_us));

        ESP_LOGI(TAG, "===============================");
    #endif
}

}
