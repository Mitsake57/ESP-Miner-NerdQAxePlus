
#pragma once

#include <cstdint>

namespace job_timing {

struct Sample {
    int pool;
    int asic_job_id;

    char job_id[96];
    char extranonce2[40];

    int64_t notify_us;
    int64_t build_start_us;
    int64_t build_end_us;
    int64_t send_start_us;
    int64_t send_end_us;
    int64_t first_result_us;
    int64_t submit_us;

    bool claimed;
    bool built;
    bool sent;
    bool done;
};

void notify(int pool, const char *job_id, int64_t time_us);

bool begin_build(int pool, const char *job_id, int64_t time_us);

void cancel_build(int pool, const char *job_id);

void end_build(int pool, const char *job_id,
               const char *extranonce2, int64_t time_us);

void begin_send(int pool, const char *job_id,
                const char *extranonce2, int64_t time_us);

void end_send(int pool, const char *job_id,
              const char *extranonce2, int asic_job_id,
              int64_t time_us);

bool complete(int pool, const char *job_id,
              const char *extranonce2, int asic_job_id,
              int64_t result_us, int64_t submit_us,
              Sample *output);

void print(const Sample &sample);

}
