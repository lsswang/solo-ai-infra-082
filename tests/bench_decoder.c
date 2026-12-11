#include "recwave.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EVENT_COUNT 18000
#define FRAGMENT_COUNT 2
#define TOTAL_FRAMES (EVENT_COUNT * FRAGMENT_COUNT)
#define PAYLOAD_SIZE 128
#define REASSEMBLED_SIZE (PAYLOAD_SIZE * FRAGMENT_COUNT)
#define MAX_STREAM_BYTES ((TOTAL_FRAMES * (RECW_OVERHEAD + PAYLOAD_SIZE)) + \
                          (EVENT_COUNT / 29) * 96 + \
                          (EVENT_COUNT / 47) * (RECW_OVERHEAD + PAYLOAD_SIZE) + \
                          4096)

typedef struct XorShift32 {
    uint32_t state;
} XorShift32;

static uint32_t rng_next(XorShift32 *rng) {
    uint32_t x = rng->state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng->state = x;
    return x;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static size_t peak_rss_bytes(void) {
    FILE *file = fopen("/proc/self/status", "r");
    if (file == NULL)
        return 0;
    char line[256];
    size_t result = 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        unsigned long kb = 0;
        if (sscanf(line, "VmHWM: %lu kB", &kb) == 1) {
            result = (size_t)kb * 1024;
            break;
        }
    }
    fclose(file);
    return result;
}

typedef struct BenchCallback {
    uint32_t events;
    uint64_t payload_bytes;
    bool ok;
} BenchCallback;

static bool bench_event(const RecWaveEvent *event, void *user_data) {
    BenchCallback *callback = user_data;
    if (event->fragments != FRAGMENT_COUNT ||
        event->payload_size != REASSEMBLED_SIZE) {
        callback->ok = false;
        return false;
    }
    /* Touch the output once so reassembly cannot be elided. */
    uint8_t sum = 0;
    for (size_t i = 0; i < event->payload_size; i += 4093)
        sum ^= (uint8_t)event->payload[i];
    callback->payload_bytes += event->payload_size + sum * 0;
    callback->events++;
    return true;
}

static void build_stream(uint8_t *stream, size_t *out_length) {
    XorShift32 rng = {.state = 0x12345678u};
    size_t length = 0;
    uint8_t payload[PAYLOAD_SIZE];
    size_t written = 0;
    int rc = RECW_OK;

    for (uint32_t event = 0; event < EVENT_COUNT; ++event) {
        for (uint32_t i = 0; i < PAYLOAD_SIZE; ++i)
            payload[i] = (uint8_t)rng_next(&rng);
        /* Deterministic payload-embedded pseudo magic in every event. */
        memcpy(payload + 73, "REC1", 4);
        memcpy(payload + 110, "REC1", 4);

        for (uint16_t fragment = 0; fragment < FRAGMENT_COUNT; ++fragment) {
            const uint8_t *part = payload;
            uint16_t part_size = PAYLOAD_SIZE;
            size_t frame_size = recwave_frame_size(part_size);

            /*
             * Inject corrupt frames before valid frames.  They retain magic and
             * a plausible header, while a payload flip guarantees CRC rejection.
             */
            if ((event % 29) == 0 && fragment == 0) {
                uint8_t noise[96];
                for (size_t i = 0; i < sizeof(noise); ++i)
                    noise[i] = (uint8_t)rng_next(&rng);
                if (length + sizeof(noise) > MAX_STREAM_BYTES)
                    exit(2);
                memcpy(stream + length, noise, sizeof(noise));
                length += sizeof(noise);
            }
            if ((event % 47) == 0 && fragment == 1) {
                size_t corrupt_size = recwave_frame_size(part_size);
                if (length + corrupt_size > MAX_STREAM_BYTES)
                    exit(2);
                rc = recwave_write_frame(stream + length,
                                         MAX_STREAM_BYTES - length, &written,
                                         RECW_TYPE_DATA,
                                         800000u + event, 3, 4,
                                         part, part_size);
                if (rc != RECW_OK || written != corrupt_size)
                    exit(3);
                stream[length + RECW_HEADER_SIZE + 3] ^= 0x80;
                length += corrupt_size;
            }

            if (length + frame_size > MAX_STREAM_BYTES)
                exit(4);
            rc = recwave_write_frame(stream + length, MAX_STREAM_BYTES - length,
                                     &written, RECW_TYPE_DATA, event, fragment,
                                     FRAGMENT_COUNT, part, part_size);
            if (rc != RECW_OK)
                exit(5);
            length += frame_size;
        }
    }
    *out_length = length;
}

int main(void) {
    uint8_t *stream = malloc(MAX_STREAM_BYTES);
    if (stream == NULL)
        return 1;
    size_t length = 0;
    build_stream(stream, &length);

    double best_total = 1.0e100;
    double best_validation = 0;
    double best_reassembly = 0;
    BenchCallback callback = {0};

    for (int iteration = 0; iteration < 3; ++iteration) {
        callback = (BenchCallback){.ok = true};
        RecWaveConfig config = {
            .max_events = 1024,
            .max_event_bytes = 4u * 1024u * 1024u,
            .event_fn = bench_event,
            .user_data = &callback
        };
        RecWaveDecoder *decoder = recwave_decoder_new(&config);
        if (decoder == NULL)
            return 2;

        uint64_t start = now_ns();
        int rc = recwave_decoder_feed(decoder, stream, length, 0, 0);
        uint64_t end = now_ns();
        if (rc != RECW_OK || !callback.ok || callback.events != EVENT_COUNT) {
            fprintf(stderr, "decode failure rc=%d events=%u ok=%d\n", rc,
                    callback.events, callback.ok);
            return 3;
        }
        const RecWaveStats *stats = recwave_decoder_stats(decoder);
        double total_ms = (double)(end - start) / 1.0e6;
        if (total_ms < best_total) {
            best_total = total_ms;
            best_validation = (double)stats->validate_ns / 1.0e6;
            best_reassembly = (double)stats->reassembly_ns / 1.0e6;
        }
        recwave_decoder_free(decoder);
    }

    size_t rss = peak_rss_bytes();
    printf("events=%u frames=%u stream_bytes=%zu\n", EVENT_COUNT, TOTAL_FRAMES,
           length);
    printf("total=%.3f ms validation=%.3f ms reassembly=%.3f ms\n", best_total,
           best_validation, best_reassembly);
    printf("peak_rss=%zu bytes (%.2f MiB)\n", rss, (double)rss / 1048576.0);
    if (best_total > 650.0) {
        fputs("performance budget exceeded\n", stderr);
        return 4;
    }
    if (rss > 140u * 1024u * 1024u) {
        fputs("memory budget exceeded\n", stderr);
        return 5;
    }
    free(stream);
    return 0;
}
