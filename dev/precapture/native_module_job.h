#ifndef PRECAPTURE_NATIVE_MODULE_JOB_H
#define PRECAPTURE_NATIVE_MODULE_JOB_H
#include <stddef.h>
#include <stdint.h>

#define CAMERA_JOB_ABI 1u
#define CAMERA_JOB_RESULT_CAP 8192u

struct camera_job_sink {
    uint32_t abi;
    uint32_t bytes;
    void *context;
    int (*publish)(void *context, const void *payload, size_t bytes);
};

typedef int (*camera_job_run_v1_fn)(const struct camera_job_sink *, uint64_t);
#endif
