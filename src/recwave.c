#include "recwave.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct EventPart {
    uint16_t fragment_no;
    uint16_t length;
    uint32_t stored_offset;
} EventPart;

typedef struct EventSlot {
    uint32_t event_id;
    uint16_t fragments;
    uint8_t type;
    bool used;
    bool complete;
    size_t received;
    size_t capacity;
    size_t total_size;
    size_t part_count;
    size_t part_capacity;
    uint64_t start_offset;
    uint64_t end_offset;
    uint8_t *payload;
    EventPart *parts;
    bool *present;
    size_t present_capacity;
    struct EventSlot *hash_next;
} EventSlot;

struct RecWaveDecoder {
    RecWaveConfig config;
    RecWaveStats stats;
    uint8_t *buffer;
    size_t capacity;
    size_t length;
    uint64_t buffer_base;
    uint8_t *replay;
    size_t replay_capacity;
    size_t replay_length;
    size_t replay_offset;
    uint64_t replay_base;
    uint64_t checkpoint;
    EventSlot *slots;
    EventSlot **slot_hash;
    size_t slot_count;
};

static uint16_t load_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t load_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_u16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void store_u32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

#if defined(__x86_64__) || defined(__i386__)
static uint64_t rdtsc_ticks(void) {
    return (uint64_t)__builtin_ia32_rdtsc();
}

static uint64_t perf_ns(void) {
    static uint64_t base_tick;
    static uint64_t base_ns;
    static double ns_per_tick;
    static bool calibrated;
    if (!calibrated) {
        uint64_t start_time = monotonic_ns();
        uint64_t start_tick = rdtsc_ticks();
        while (monotonic_ns() - start_time < 1000000ull) {
            /* One millisecond is enough to calibrate an invariant TSC. */
        }
        uint64_t elapsed_ticks = rdtsc_ticks() - start_tick;
        uint64_t elapsed_ns = monotonic_ns() - start_time;
        ns_per_tick = (double)elapsed_ns / (double)elapsed_ticks;
        base_tick = rdtsc_ticks();
        base_ns = monotonic_ns();
        calibrated = true;
    }
    return base_ns + (uint64_t)((double)(rdtsc_ticks() - base_tick) *
                                ns_per_tick);
}
#else
#define perf_ns monotonic_ns
#endif

static uint32_t crc_table[256];
static bool crc_table_ready;

static void init_crc_table(void) {
    if (crc_table_ready)
        return;
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t crc = i;
        for (unsigned bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)(0u - (crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
        crc_table[i] = crc;
    }
    crc_table_ready = true;
}

uint32_t recwave_crc32(const uint8_t *data, size_t length) {
    init_crc_table();
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < length; ++i)
        crc = crc_table[(crc ^ data[i]) & 0xffu] ^ (crc >> 8);
    return crc ^ UINT32_MAX;
}

size_t recwave_frame_size(uint16_t payload_length) {
    return (size_t)RECW_OVERHEAD + payload_length;
}

bool recwave_header_valid(const uint8_t header[RECW_HEADER_SIZE]) {
    if (header[0] != RECW_MAGIC0 || header[1] != RECW_MAGIC1 ||
        header[2] != RECW_MAGIC2 || header[3] != RECW_MAGIC3)
        return false;

    uint8_t type = header[4];
    if (type != RECW_TYPE_DATA && type != RECW_TYPE_NAMEPLATE)
        return false;
    if (header[5] != 0)
        return false;

    uint16_t length = load_u16(header + 6);
    if (length == 0)
        return false;

    uint16_t fragments = load_u16(header + 14);
    if (fragments == 0 || fragments > RECW_MAX_FRAGMENTS)
        return false;
    if (load_u16(header + 12) >= fragments)
        return false;
    return true;
}

int recwave_write_frame(uint8_t *out, size_t capacity, size_t *written,
                        uint8_t type, uint32_t event_id,
                        uint16_t fragment_no, uint16_t fragments,
                        const uint8_t *payload, uint16_t length) {
    if (out == NULL || written == NULL || fragments == 0 ||
        fragment_no >= fragments || (length > 0 && payload == NULL) ||
        (type != RECW_TYPE_DATA && type != RECW_TYPE_NAMEPLATE))
        return RECW_E_INVALID;

    size_t total = recwave_frame_size(length);
    if (capacity < total)
        return RECW_E_LIMIT;

    out[0] = RECW_MAGIC0;
    out[1] = RECW_MAGIC1;
    out[2] = RECW_MAGIC2;
    out[3] = RECW_MAGIC3;
    out[4] = type;
    out[5] = 0;
    store_u16(out + 6, length);
    store_u32(out + 8, event_id);
    store_u16(out + 12, fragment_no);
    store_u16(out + 14, fragments);
    if (length != 0)
        memcpy(out + RECW_HEADER_SIZE, payload, length);
    store_u32(out + RECW_HEADER_SIZE + length,
              recwave_crc32(out, RECW_HEADER_SIZE + length));
    *written = total;
    return RECW_OK;
}

static void ensure_defaults(RecWaveConfig *config) {
    if (config->max_events == 0)
        config->max_events = 32;
    if (config->max_event_bytes == 0)
        config->max_event_bytes = 4u * 1024u * 1024u;
}

RecWaveDecoder *recwave_decoder_new(const RecWaveConfig *config) {
    RecWaveConfig defaults = {0};
    if (config != NULL)
        defaults = *config;
    ensure_defaults(&defaults);

    RecWaveDecoder *decoder = calloc(1, sizeof(*decoder));
    if (decoder == NULL)
        return NULL;
    decoder->config = defaults;
    decoder->slots = calloc(defaults.max_events, sizeof(EventSlot));
    if (decoder->slots == NULL) {
        free(decoder);
        return NULL;
    }
    decoder->slot_count = defaults.max_events;
    decoder->slot_hash = calloc(defaults.max_events, sizeof(EventSlot *));
    if (decoder->slot_hash == NULL) {
        free(decoder->slots);
        free(decoder);
        return NULL;
    }
    return decoder;
}

static void reset_slot(EventSlot *slot) {
    bool *present = slot->present;
    EventPart *parts = slot->parts;
    uint8_t *payload = slot->payload;
    size_t present_capacity = slot->present_capacity;
    size_t part_capacity = slot->part_capacity;
    size_t payload_capacity = slot->capacity;
    memset(slot, 0, sizeof(*slot));
    slot->present = present;
    slot->parts = parts;
    slot->payload = payload;
    if (present != NULL) {
        /* present capacity is at least the largest fragment count seen. */
        memset(present, 0, present_capacity * sizeof(bool));
    }
    slot->part_capacity = part_capacity;
    slot->capacity = payload_capacity;
}

static void free_slot(EventSlot *slot) {
    free(slot->payload);
    free(slot->present);
    free(slot->parts);
    memset(slot, 0, sizeof(*slot));
}

void recwave_decoder_free(RecWaveDecoder *decoder) {
    if (decoder == NULL)
        return;
    for (size_t i = 0; i < decoder->slot_count; ++i)
        free_slot(&decoder->slots[i]);
    free(decoder->slots);
    free(decoder->slot_hash);
    free(decoder->buffer);
    free(decoder->replay);
    free(decoder);
}

uint64_t recwave_decoder_checkpoint(const RecWaveDecoder *decoder) {
    return decoder->checkpoint;
}

const RecWaveStats *recwave_decoder_stats(const RecWaveDecoder *decoder) {
    return decoder == NULL ? NULL : &decoder->stats;
}

static size_t slot_hash_index(const RecWaveDecoder *decoder,
                              uint32_t event_id) {
    return ((uint64_t)event_id * 0x9e3779b97f4a7c15ull) % decoder->slot_count;
}

static EventSlot *find_slot(RecWaveDecoder *decoder, uint32_t event_id) {
    size_t bucket = slot_hash_index(decoder, event_id);
    for (EventSlot *slot = decoder->slot_hash[bucket]; slot != NULL;
         slot = slot->hash_next) {
        if (slot->event_id == event_id)
            return slot;
    }
    return NULL;
}

static void detach_slot(RecWaveDecoder *decoder, EventSlot *target) {
    size_t bucket = slot_hash_index(decoder, target->event_id);
    EventSlot **link = &decoder->slot_hash[bucket];
    while (*link != NULL) {
        if (*link == target) {
            *link = target->hash_next;
            return;
        }
        link = &(*link)->hash_next;
    }
}

static void attach_slot(RecWaveDecoder *decoder, EventSlot *slot) {
    size_t bucket = slot_hash_index(decoder, slot->event_id);
    slot->hash_next = decoder->slot_hash[bucket];
    decoder->slot_hash[bucket] = slot;
}

static EventSlot *reuse_slot(RecWaveDecoder *decoder) {
    /* Completed events are reusable; incomplete events remain fault-tolerant. */
    for (size_t i = 0; i < decoder->slot_count; ++i) {
        if (decoder->slots[i].complete) {
            detach_slot(decoder, &decoder->slots[i]);
            reset_slot(&decoder->slots[i]);
            return &decoder->slots[i];
        }
    }
    for (size_t i = 0; i < decoder->slot_count; ++i) {
        if (!decoder->slots[i].used) {
            detach_slot(decoder, &decoder->slots[i]);
            reset_slot(&decoder->slots[i]);
            return &decoder->slots[i];
        }
    }
    return NULL;
}

static EventSlot *get_or_reuse_slot(RecWaveDecoder *decoder,
                                    uint32_t event_id) {
    EventSlot *slot = find_slot(decoder, event_id);
    if (slot != NULL)
        return slot;
    slot = reuse_slot(decoder);
    if (slot == NULL)
        return NULL;
    slot->used = true;
    slot->event_id = event_id;
    attach_slot(decoder, slot);
    return slot;
}

static int emit_event(RecWaveDecoder *decoder, EventSlot *slot) {
    if (slot->received != slot->fragments ||
        slot->total_size > decoder->config.max_event_bytes)
        return RECW_E_LIMIT;

    for (uint16_t i = 0; i < slot->fragments; ++i) {
        if (!slot->present[i])
            return RECW_E_LIMIT;
    }

    bool ordered_stream = true;
    for (uint16_t i = 0; ordered_stream && i < slot->fragments; ++i)
        ordered_stream = slot->parts[i].fragment_no == i;

    uint8_t *ordered;
    bool borrowed = false;
    if (ordered_stream) {
        ordered = slot->payload;
        borrowed = true;
    } else {
        ordered = malloc(slot->total_size ? slot->total_size : 1);
        if (ordered == NULL)
            return RECW_E_LIMIT;
        size_t output_offset = 0;
        for (uint16_t i = 0; i < slot->fragments; ++i) {
            for (size_t j = 0; j < slot->part_count; ++j) {
                if (slot->parts[j].fragment_no == i) {
                    memcpy(ordered + output_offset,
                           slot->payload + slot->parts[j].stored_offset,
                           slot->parts[j].length);
                    output_offset += slot->parts[j].length;
                    break;
                }
            }
        }
    }

    RecWaveEvent event = {
        .event_id = slot->event_id,
        .fragments = slot->fragments,
        .type = slot->type,
        .payload = ordered,
        .payload_size = slot->total_size,
        .start_offset = slot->start_offset,
        .end_offset = slot->end_offset
    };
    bool keep_going = true;
    if (decoder->config.event_fn != NULL)
        keep_going = decoder->config.event_fn(&event, decoder->config.user_data);
    if (!borrowed)
        free(ordered);
    if (!keep_going)
        return RECW_E_IO;

    decoder->stats.completed_events++;
    decoder->checkpoint = slot->end_offset;
    slot->complete = true;
    if (decoder->replay_length > 0 &&
        decoder->checkpoint > decoder->replay_base &&
        decoder->checkpoint <= decoder->replay_base + decoder->replay_length) {
        size_t consumed = (size_t)(decoder->checkpoint - decoder->replay_base);
        decoder->replay_offset += consumed;
        decoder->replay_length -= consumed;
        decoder->replay_base = decoder->checkpoint;
    }
    return RECW_OK;
}

static int grow_buffer(uint8_t **buffer, size_t *capacity, size_t needed) {
    if (*capacity >= needed)
        return RECW_OK;
    size_t next = *capacity == 0 ? 4096 : *capacity * 2;
    while (next < needed)
        next *= 2;
    uint8_t *grown = realloc(*buffer, next);
    if (grown == NULL)
        return RECW_E_LIMIT;
    *buffer = grown;
    *capacity = next;
    return RECW_OK;
}

static int grow_parts(EventPart **parts, size_t *capacity, size_t needed) {
    if (*capacity >= needed)
        return RECW_OK;
    size_t next = *capacity == 0 ? 8 : *capacity * 2;
    while (next < needed)
        next *= 2;
    EventPart *grown = realloc(*parts, next * sizeof(EventPart));
    if (grown == NULL)
        return RECW_E_LIMIT;
    *parts = grown;
    *capacity = next;
    return RECW_OK;
}

static int reassemble(RecWaveDecoder *decoder, const RecWaveFrame *frame,
                      uint64_t start, uint64_t end) {
    EventSlot *slot = get_or_reuse_slot(decoder, frame->event_id);
    if (slot == NULL) {
        decoder->stats.bad_fragment++;
        return RECW_E_LIMIT;
    }
    bool fresh_slot = slot->fragments == 0 && slot->received == 0;
    if (fresh_slot) {
        slot->fragments = frame->fragments;
        slot->type = frame->type;
        slot->start_offset = start;
    } else if (slot->fragments != frame->fragments || slot->type != frame->type) {
        /* Semantically inconsistent references to the same event id. */
        detach_slot(decoder, slot);
        reset_slot(slot);
        slot->used = true;
        slot->event_id = frame->event_id;
        attach_slot(decoder, slot);
        slot->fragments = frame->fragments;
        slot->type = frame->type;
        slot->start_offset = start;
        decoder->stats.bad_fragment++;
    }

    if (frame->fragment_no >= slot->fragments) {
        decoder->stats.bad_fragment++;
        return RECW_OK;
    }
    if (slot->present != NULL && slot->present[frame->fragment_no]) {
        decoder->stats.duplicate_fragments++;
        return RECW_OK;
    }
    size_t new_total = slot->total_size + (size_t)frame->length;
    if (new_total > decoder->config.max_event_bytes ||
        new_total < slot->total_size) {
        decoder->stats.bad_fragment++;
        return RECW_E_LIMIT;
    }

    int rc;
    if (slot->present == NULL) {
        bool *present = calloc(slot->fragments, sizeof(bool));
        if (present == NULL)
            return RECW_E_LIMIT;
        slot->present = present;
        slot->present_capacity = slot->fragments;
    } else if (slot->present_capacity < slot->fragments) {
        bool *grown = realloc(slot->present,
                              slot->fragments * sizeof(bool));
        if (grown == NULL)
            return RECW_E_LIMIT;
        memset(grown + slot->present_capacity, 0,
               (slot->fragments - slot->present_capacity) * sizeof(bool));
        slot->present = grown;
        slot->present_capacity = slot->fragments;
    }
    rc = grow_parts(&slot->parts, &slot->part_capacity,
                    slot->part_count + 1);
    if (rc != RECW_OK)
        return rc;

    size_t stored_offset = slot->total_size;
    rc = grow_buffer(&slot->payload, &slot->capacity, new_total);
    if (rc != RECW_OK)
        return rc;
    memcpy(slot->payload + stored_offset, frame->payload, frame->length);
    slot->parts[slot->part_count++] = (EventPart){
        .fragment_no = frame->fragment_no,
        .length = frame->length,
        .stored_offset = (uint32_t)stored_offset
    };
    slot->total_size += frame->length;
    slot->present[frame->fragment_no] = true;
    slot->received++;
    slot->end_offset = end;
    if (slot->received == slot->fragments)
        return emit_event(decoder, slot);
    return RECW_OK;
}

static int accept_frame(RecWaveDecoder *decoder, const uint8_t *frame,
                        size_t total, uint64_t absolute_start,
                        uint64_t resume_offset) {
    RecWaveFrame parsed = {
        .type = frame[4],
        .length = load_u16(frame + 6),
        .event_id = load_u32(frame + 8),
        .fragment_no = load_u16(frame + 12),
        .fragments = load_u16(frame + 14),
        .payload = frame + RECW_HEADER_SIZE
    };
    uint64_t end = absolute_start + total;

    /* Ignore complete frames that are entirely inside restart overlap. */
    if (end <= resume_offset) {
        decoder->stats.valid_frames++;
        return RECW_OK;
    }
    decoder->stats.valid_frames++;
    return reassemble(decoder, &parsed, absolute_start, end);}

static int append_input(RecWaveDecoder *decoder, const uint8_t *data,
                        size_t length, uint64_t base_offset) {
    if (decoder->length > 0 &&
        base_offset != decoder->buffer_base + decoder->length) {
        /*
         * A non-contiguous gap cannot be repaired.  Retain the old partial
         * bytes for diagnostics would hide the discontinuity, so discard them.
         */
        decoder->length = 0;
        decoder->buffer_base = base_offset;
    } else if (decoder->length == 0) {
        decoder->buffer_base = base_offset;
    }
    if (decoder->replay_length == 0)
        decoder->replay_base = base_offset;

    if (decoder->capacity - decoder->length < length) {
        size_t wanted = decoder->length + length;
        size_t next = decoder->capacity == 0 ? 4096 : decoder->capacity;
        while (next < wanted)
            next *= 2;
        uint8_t *grown = realloc(decoder->buffer, next);
        if (grown == NULL)
            return RECW_E_LIMIT;
        decoder->buffer = grown;
        decoder->capacity = next;
    }
    memcpy(decoder->buffer + decoder->length, data, length);
    decoder->length += length;
    if (decoder->replay_capacity - (decoder->replay_offset + decoder->replay_length) < length) {
        if (decoder->replay_length > 0)
            memmove(decoder->replay,
                    decoder->replay + decoder->replay_offset,
                    decoder->replay_length);
        decoder->replay_offset = 0;
    }
    if (decoder->replay_capacity - decoder->replay_length < length) {
        size_t wanted = decoder->replay_length + length;
        size_t next = decoder->replay_capacity == 0 ? 4096 : decoder->replay_capacity;
        while (next < wanted)
            next *= 2;
        uint8_t *grown = realloc(decoder->replay, next);
        if (grown == NULL)
            return RECW_E_LIMIT;
        decoder->replay = grown;
        decoder->replay_capacity = next;
    }
    memcpy(decoder->replay + decoder->replay_offset + decoder->replay_length,
           data, length);
    decoder->replay_length += length;
    decoder->stats.bytes += length;
    return RECW_OK;
}

int recwave_decoder_feed(RecWaveDecoder *decoder, const uint8_t *data,
                         size_t length, uint64_t base_offset,
                         uint64_t resume_offset) {
    if (decoder == NULL || (length > 0 && data == NULL))
        return RECW_E_INVALID;
    if (length == 0)
        return RECW_OK;
    if (resume_offset > decoder->checkpoint)
        return RECW_E_INVALID;

    /*
     * A restarted producer is allowed to resend bytes before the byte it stopped
     * at. Drop the already-covered prefix while retaining the new suffix.
     */
    uint64_t stream_end = decoder->replay_base + decoder->replay_length;
    if (decoder->replay_length > 0 && base_offset < stream_end) {
        uint64_t overlap = stream_end - base_offset;
        if (overlap >= length)
            return RECW_OK;
        data += (size_t)overlap;
        length -= (size_t)overlap;
        base_offset = stream_end;
    }

    uint64_t feed_start = perf_ns();
    int rc = append_input(decoder, data, length, base_offset);
    if (rc != RECW_OK)
        return rc;

    size_t pos = 0;
    uint64_t reassembly_ns = 0;
    uint64_t parse_start = perf_ns();
    while (pos < decoder->length) {
        uint8_t *p = decoder->buffer + pos;
        size_t remain = decoder->length - pos;
        if (p[0] != RECW_MAGIC0) {
            pos++;
            decoder->stats.resync_bytes_skipped++;
            continue;
        }
        if (remain < RECW_HEADER_SIZE)
            break;
        if (p[1] != RECW_MAGIC1 || p[2] != RECW_MAGIC2 ||
            p[3] != RECW_MAGIC3 || !recwave_header_valid(p)) {
            pos++;
            decoder->stats.resync_bytes_skipped++;
            decoder->stats.bad_length_or_type++;
            continue;
        }

        uint16_t payload_length = load_u16(p + 6);
        size_t total = recwave_frame_size(payload_length);
        if (remain < total)
            break;
        uint32_t expected = load_u32(p + RECW_HEADER_SIZE + payload_length);
        uint32_t actual = recwave_crc32(p, RECW_HEADER_SIZE + payload_length);
        if (expected != actual) {
            pos++;
            decoder->stats.bad_crc++;
            decoder->stats.resync_bytes_skipped++;
            continue;
        }

        uint64_t absolute_start = decoder->buffer_base + pos;
        uint64_t reassembly_start = monotonic_ns();
        rc = accept_frame(decoder, p, total, absolute_start, resume_offset);
        reassembly_ns += monotonic_ns() - reassembly_start;
        if (rc != RECW_OK)
            return rc;
        pos += total;
    }

    uint64_t parse_elapsed = perf_ns() - parse_start;
    decoder->stats.validate_ns += parse_elapsed > reassembly_ns
                                      ? parse_elapsed - reassembly_ns
                                      : 0;
    decoder->stats.reassembly_ns += reassembly_ns;
    decoder->stats.feed_ns += perf_ns() - feed_start;
    if (pos > 0) {
        size_t remaining = decoder->length - pos;
        memmove(decoder->buffer, decoder->buffer + pos, remaining);
        decoder->buffer_base += pos;
        decoder->length = remaining;
    }
    return RECW_OK;
}

int recwave_decoder_feed_after_checkpoint(RecWaveDecoder *decoder,
                                          const uint8_t *data, size_t length,
                                          uint64_t base_offset) {
    if (decoder == NULL || (length > 0 && data == NULL))
        return RECW_E_INVALID;
    return recwave_decoder_feed(decoder, data, length, base_offset,
                                decoder->checkpoint);
}

int recwave_decoder_get_checkpoint(const RecWaveDecoder *decoder,
                                   RecWaveCheckpoint *checkpoint) {
    if (decoder == NULL || checkpoint == NULL)
        return RECW_E_INVALID;
    memset(checkpoint, 0, sizeof(*checkpoint));
    checkpoint->committed_offset = decoder->checkpoint;
    checkpoint->pending_base = decoder->replay_base;
    checkpoint->pending_length = decoder->replay_length;
    checkpoint->pending_capacity = decoder->replay_length;
    if (decoder->replay_length > 0) {
        checkpoint->pending_bytes = malloc(decoder->replay_length);
        if (checkpoint->pending_bytes == NULL)
            return RECW_E_LIMIT;
        memcpy(checkpoint->pending_bytes,
               decoder->replay + decoder->replay_offset, decoder->replay_length);
    }
    return RECW_OK;
}

void recwave_checkpoint_free(RecWaveCheckpoint *checkpoint) {
    if (checkpoint == NULL)
        return;
    free(checkpoint->pending_bytes);
    memset(checkpoint, 0, sizeof(*checkpoint));
}

int recwave_decoder_feed_checkpoint(RecWaveDecoder *decoder,
                                    const RecWaveCheckpoint *checkpoint) {
    if (decoder == NULL || checkpoint == NULL ||
        checkpoint->pending_length > checkpoint->pending_capacity ||
        (checkpoint->pending_length > 0 && checkpoint->pending_bytes == NULL))
        return RECW_E_INVALID;
    decoder->checkpoint = checkpoint->committed_offset;
    decoder->length = 0;
    decoder->replay_length = 0;
    decoder->replay_offset = 0;
    for (size_t i = 0; i < decoder->slot_count; ++i)
        reset_slot(&decoder->slots[i]);
    memset(decoder->slot_hash, 0,
           decoder->slot_count * sizeof(decoder->slot_hash[0]));
    if (checkpoint->pending_length == 0)
        return RECW_OK;
    /* Pending bytes were never across an emitted event boundary. */
    return recwave_decoder_feed(decoder, checkpoint->pending_bytes,
                                checkpoint->pending_length,
                                checkpoint->pending_base, decoder->checkpoint);
}

size_t recwave_legacy_hardcut_events(const uint8_t *data, size_t length,
                                     uint32_t *event_ids,
                                     size_t event_id_capacity) {
    size_t produced = 0;
    size_t cursor = 0;
    while (cursor + RECW_HEADER_SIZE <= length) {
        if (data[cursor] != RECW_MAGIC0 || data[cursor + 1] != RECW_MAGIC1 ||
            data[cursor + 2] != RECW_MAGIC2 || data[cursor + 3] != RECW_MAGIC3) {
            cursor++;
            continue;
        }
        if (!recwave_header_valid(data + cursor)) {
            cursor++;
            continue;
        }
        uint16_t payload_length = load_u16(data + cursor + 6);
        size_t total = recwave_frame_size(payload_length);
        if (cursor + total > length)
            break;
        uint32_t expected = load_u32(data + cursor + RECW_HEADER_SIZE + payload_length);
        uint32_t actual = recwave_crc32(data + cursor,
                                        RECW_HEADER_SIZE + payload_length);
        if (expected != actual) {
            /* The old script discarded its read buffer at this point. */
            cursor = length;
            break;
        }
        /* Old behavior: immediately cut again at any magic inside the payload. */
        for (size_t inner = RECW_HEADER_SIZE;
             inner + 4 <= (size_t)RECW_HEADER_SIZE + payload_length; ++inner) {
            if (data[cursor + inner] == RECW_MAGIC0 &&
                data[cursor + inner + 1] == RECW_MAGIC1 &&
                data[cursor + inner + 2] == RECW_MAGIC2 &&
                data[cursor + inner + 3] == RECW_MAGIC3) {
                cursor = length;
                break;
            }
        }
        if (cursor == length)
            break;
        if (produced < event_id_capacity)
            event_ids[produced] = load_u32(data + cursor + 8);
        produced++;
        cursor += total;
    }
    return produced;
}
