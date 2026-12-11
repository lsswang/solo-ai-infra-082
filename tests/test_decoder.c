#include "isolation.h"
#include "recwave.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct EventVector {
    RecWaveEvent *items;
    size_t count;
    size_t capacity;
} EventVector;

static bool collect_event(const RecWaveEvent *event, void *user_data) {
    EventVector *vector = user_data;
    if (vector->count == vector->capacity) {
        size_t next = vector->capacity == 0 ? 8 : vector->capacity * 2;
        RecWaveEvent *grown = realloc(vector->items, next * sizeof(*grown));
        if (grown == NULL)
            return false;
        vector->items = grown;
        vector->capacity = next;
    }
    RecWaveEvent *copy = &vector->items[vector->count++];
    copy->event_id = event->event_id;
    copy->fragments = event->fragments;
    copy->type = event->type;
    copy->start_offset = event->start_offset;
    copy->end_offset = event->end_offset;
    copy->payload_size = event->payload_size;
    copy->payload = malloc(event->payload_size ? event->payload_size : 1);
    if (copy->payload == NULL)
        return false;
    memcpy((void *)copy->payload, event->payload, event->payload_size);
    return true;
}

static void vector_free(EventVector *vector) {
    for (size_t i = 0; i < vector->count; ++i)
        free((void *)vector->items[i].payload);
    free(vector->items);
    memset(vector, 0, sizeof(*vector));
}

static void reserve_bytes(uint8_t **buffer, size_t *length, size_t *capacity,
                          size_t n) {
    if (*capacity - *length < n) {
        size_t next = *capacity == 0 ? 64 : *capacity;
        while (next < *length + n)
            next *= 2;
        uint8_t *grown = realloc(*buffer, next);
        assert(grown != NULL);
        *buffer = grown;
        *capacity = next;
    }
}

static void append_bytes(uint8_t **buffer, size_t *length, size_t *capacity,
                         const uint8_t *data, size_t n) {
    reserve_bytes(buffer, length, capacity, n);
    memcpy(*buffer + *length, data, n);
    *length += n;
}

static void append_frame(uint8_t **buffer, size_t *length, size_t *capacity,
                         uint8_t type, uint32_t event_id,
                         uint16_t fragment_no, uint16_t fragments,
                         const uint8_t *payload, uint16_t payload_length) {
    size_t frame_size = recwave_frame_size(payload_length);
    size_t old = *length;
    reserve_bytes(buffer, length, capacity, frame_size);
    size_t written = 0;
    int rc = recwave_write_frame(*buffer + old, frame_size, &written, type,
                                 event_id, fragment_no, fragments, payload,
                                 payload_length);
    assert(rc == RECW_OK && written == frame_size);
    *length += frame_size;
}

static RecWaveConfig vector_config(EventVector *vector) {
    return (RecWaveConfig){
        .max_events = 32,
        .max_event_bytes = 1024 * 1024,
        .event_fn = collect_event,
        .user_data = vector
    };
}

static void decode_all(EventVector *events, const uint8_t *data, size_t length) {
    RecWaveConfig config = vector_config(events);
    RecWaveDecoder *decoder = recwave_decoder_new(&config);
    assert(decoder != NULL);
    assert(recwave_decoder_feed(decoder, data, length, 0, 0) == RECW_OK);
    recwave_decoder_free(decoder);
}

static void assert_same_events(const EventVector *expected,
                               const EventVector *actual) {
    assert(expected->count == actual->count);
    for (size_t i = 0; i < expected->count; ++i) {
        const RecWaveEvent *a = &expected->items[i];
        const RecWaveEvent *b = &actual->items[i];
        assert(a->event_id == b->event_id);
        assert(a->fragments == b->fragments);
        assert(a->type == b->type);
        assert(a->payload_size == b->payload_size);
        assert(a->start_offset == b->start_offset);
        assert(a->end_offset == b->end_offset);
        assert(memcmp(a->payload, b->payload, a->payload_size) == 0);
    }
}

static uint8_t *make_event_stream(size_t *out_length,
                                  const uint8_t *seed_payload,
                                  size_t seed_length) {
    uint8_t *stream = NULL;
    size_t length = 0;
    size_t capacity = 0;
    uint16_t pieces = 2;
    uint16_t cut = (uint16_t)(seed_length / 2);
    append_frame(&stream, &length, &capacity, RECW_TYPE_DATA, 77, 0, pieces,
                 seed_payload, cut);
    /* A valid payload-embedded magic sits in the second fragment. */
    append_frame(&stream, &length, &capacity, RECW_TYPE_DATA, 77, 1, pieces,
                 seed_payload + cut, (uint16_t)(seed_length - cut));
    *out_length = length;
    return stream;
}

static void test_empty_and_chunking(void) {
    uint8_t payload[200];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)(i * 17 + 3);
    memcpy(payload + 40, "REC1", 4);
    const char split_nameplate[] = "城南变电站1号主变";
    memcpy(payload + 50, split_nameplate, strlen(split_nameplate));
    memcpy(payload + 121, "REC1", 4);

    size_t full_length = 0;
    uint8_t *full = make_event_stream(&full_length, payload, sizeof(payload));
    EventVector reference = {0};
    decode_all(&reference, full, full_length);
    assert(reference.count == 1);
    assert(memcmp(reference.items[0].payload, payload, sizeof(payload)) == 0);

    EventVector empty = {0};
    /* Zero-length feed must be a no-op, including its checkpoint argument. */
    RecWaveDecoder *empty_decoder = recwave_decoder_new(
        &(RecWaveConfig){.event_fn = collect_event, .user_data = &empty});
    assert(recwave_decoder_feed(empty_decoder, full, 0, 0, 0) == RECW_OK);
    recwave_decoder_free(empty_decoder);
    assert(empty.count == 0);

    for (size_t chunk = 1; chunk <= 37; ++chunk) {
        EventVector actual = {0};
        RecWaveConfig config = vector_config(&actual);
        RecWaveDecoder *decoder = recwave_decoder_new(&config);
        for (size_t off = 0; off < full_length; off += chunk) {
            size_t n = full_length - off;
            if (n > chunk)
                n = chunk;
            assert(recwave_decoder_feed(decoder, full + off, n, off, 0) ==
                   RECW_OK);
        }
        recwave_decoder_free(decoder);
        assert_same_events(&reference, &actual);
        vector_free(&actual);
    }

    /* Include cuts through magic, length field, Chinese UTF-8 payload and CRC. */
    size_t cuts[] = {0, 1, 2, 3, 4, 6, 7, 8, 15, 16, 17,
                     41, 57, 60, 73, 122, full_length - 1, full_length};
    for (size_t ci = 0; ci < sizeof(cuts) / sizeof(cuts[0]); ++ci) {
        size_t cut = cuts[ci];
        if (cut > full_length)
            continue;
        EventVector first_events = {0};
        RecWaveConfig first_config = vector_config(&first_events);
        RecWaveDecoder *decoder = recwave_decoder_new(&first_config);
        assert(recwave_decoder_feed(decoder, full, cut, 0, 0) == RECW_OK);
        RecWaveCheckpoint checkpoint;
        assert(recwave_decoder_get_checkpoint(decoder, &checkpoint) == RECW_OK);
        recwave_decoder_free(decoder);

        EventVector second_events = {0};
        RecWaveConfig config = vector_config(&second_events);
        decoder = recwave_decoder_new(&config);
        assert(recwave_decoder_feed_checkpoint(decoder, &checkpoint) == RECW_OK);
        /* Also resend older bytes to prove checkpoint overlap is idempotent. */
        size_t overlap = cut < 20 ? cut : 20;
        size_t resume_at = cut - overlap;
        assert(recwave_decoder_feed(decoder, full + resume_at,
                                    full_length - resume_at, resume_at,
                                    checkpoint.committed_offset) == RECW_OK);
        recwave_checkpoint_free(&checkpoint);
        recwave_decoder_free(decoder);
        assert(first_events.count + second_events.count == reference.count);
        for (size_t i = 0; i < second_events.count; ++i) {
            assert(second_events.items[i].event_id ==
                   reference.items[first_events.count + i].event_id);
        }
        vector_free(&first_events);
        vector_free(&second_events);
    }

    vector_free(&reference);
    vector_free(&empty);
    free(full);
}

static void test_dirty_frames_and_pseudo_magic(void) {
    uint8_t payload[300];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)(i ^ 0x5a);
    memcpy(payload + 33, "REC1", 4);
    const char *nameplate = "城南变电站1号主变";
    size_t name_length = strlen(nameplate);

    uint8_t *stream = NULL;
    size_t length = 0;
    size_t capacity = 0;
    append_bytes(&stream, &length, &capacity, (const uint8_t *)"xREC1z", 6);

    uint8_t bad_length[RECW_OVERHEAD + 8];
    size_t written = 0;
    assert(recwave_write_frame(bad_length, sizeof(bad_length), &written,
                               RECW_TYPE_DATA, 999, 0, 1, payload,
                               8) == RECW_OK);
    bad_length[6] = 200; /* claimed length does not match actual frame */
    bad_length[7] = 0;
    append_bytes(&stream, &length, &capacity, bad_length, written);

    uint8_t bad_type[RECW_OVERHEAD + 4];
    assert(recwave_write_frame(bad_type, sizeof(bad_type), &written,
                               RECW_TYPE_DATA, 998, 0, 1, payload,
                               4) == RECW_OK);
    bad_type[4] = 99;
    append_bytes(&stream, &length, &capacity, bad_type, written);

    uint8_t bad_crc[RECW_OVERHEAD + 10];
    assert(recwave_write_frame(bad_crc, sizeof(bad_crc), &written,
                               RECW_TYPE_DATA, 997, 0, 1, payload,
                               10) == RECW_OK);
    bad_crc[RECW_HEADER_SIZE + 5] ^= 0x01;
    append_bytes(&stream, &length, &capacity, bad_crc, written);

    append_frame(&stream, &length, &capacity, RECW_TYPE_DATA, 100, 0, 2,
                 payload, 140);
    append_frame(&stream, &length, &capacity, RECW_TYPE_DATA, 100, 1, 2,
                 payload + 140, (uint16_t)(sizeof(payload) - 140));
    append_frame(&stream, &length, &capacity, RECW_TYPE_NAMEPLATE, 101, 0, 1,
                 (const uint8_t *)nameplate, (uint16_t)name_length);

    EventVector events = {0};
    decode_all(&events, stream, length);
    assert(events.count == 2);
    assert(events.items[0].event_id == 100);
    assert(events.items[0].payload_size == sizeof(payload));
    assert(memcmp(events.items[0].payload, payload, sizeof(payload)) == 0);
    assert(events.items[1].event_id == 101);
    assert(events.items[1].type == RECW_TYPE_NAMEPLATE);
    assert(events.items[1].payload_size == name_length);
    assert(memcmp(events.items[1].payload, nameplate, name_length) == 0);

    RecWaveDecoder *probe;
    EventVector ignored = {0};
    RecWaveConfig config = vector_config(&ignored);
    probe = recwave_decoder_new(&config);
    assert(recwave_decoder_feed(probe, stream, length, 0, 0) == RECW_OK);
    const RecWaveStats *stats = recwave_decoder_stats(probe);
    assert(stats->bad_crc >= 1);
    assert(stats->bad_length_or_type >= 1);
    assert(stats->resync_bytes_skipped > 0);
    assert(stats->completed_events == 2);
    recwave_decoder_free(probe);
    vector_free(&ignored);
    vector_free(&events);
    free(stream);
}

static void test_checkpoint_no_missing_or_duplicate(void) {
    uint8_t *stream = NULL;
    size_t length = 0;
    size_t capacity = 0;
    for (uint32_t event = 1; event <= 8; ++event) {
        uint8_t payload[64];
        for (size_t i = 0; i < sizeof(payload); ++i)
            payload[i] = (uint8_t)(event + i);
        memcpy(payload + 11, "REC1", 4);
        append_frame(&stream, &length, &capacity, RECW_TYPE_DATA, event, 0, 2,
                     payload, 30);
        append_frame(&stream, &length, &capacity, RECW_TYPE_DATA, event, 1, 2,
                     payload + 30, 34);
    }

    EventVector reference = {0};
    decode_all(&reference, stream, length);

    for (size_t cut = 1; cut < length; cut += 37) {
        EventVector first = {0};
        RecWaveConfig config = vector_config(&first);
        RecWaveDecoder *decoder = recwave_decoder_new(&config);
        assert(recwave_decoder_feed(decoder, stream, cut, 0, 0) == RECW_OK);
        RecWaveCheckpoint checkpoint;
        assert(recwave_decoder_get_checkpoint(decoder, &checkpoint) == RECW_OK);
        recwave_decoder_free(decoder);

        EventVector second = {0};
        config.user_data = &second;
        decoder = recwave_decoder_new(&config);
        assert(recwave_decoder_feed_checkpoint(decoder, &checkpoint) == RECW_OK);
        assert(recwave_decoder_feed_after_checkpoint(decoder, stream + cut,
                                                      length - cut, cut) ==
               RECW_OK);
        recwave_checkpoint_free(&checkpoint);
        recwave_decoder_free(decoder);

        assert(first.count + second.count == reference.count);
        for (size_t i = 0; i < first.count; ++i)
            assert(first.items[i].event_id == reference.items[i].event_id);
        for (size_t i = 0; i < second.count; ++i)
            assert(second.items[i].event_id ==
                   reference.items[first.count + i].event_id);
        vector_free(&first);
        vector_free(&second);
    }
    vector_free(&reference);
    free(stream);
}

static void test_legacy_hardcut_regression(void) {
    uint8_t payload[180];
    memset(payload, 'A', sizeof(payload));
    memcpy(payload + 120, "REC1", 4);
    size_t length = 0;
    uint8_t *stream = make_event_stream(&length, payload, sizeof(payload));

    uint32_t legacy_ids[8] = {0};
    size_t legacy = recwave_legacy_hardcut_events(stream, length, legacy_ids, 8);
    /* Hard cutting at the second fragment's payload magic prevents completion. */
    assert(legacy == 1);
    assert(legacy_ids[0] == 77);

    EventVector modern = {0};
    decode_all(&modern, stream, length);
    assert(modern.count == 1);
    assert(modern.items[0].event_id == 77);
    vector_free(&modern);
    free(stream);
}

static void make_snapshot(IsoFeederSnapshot *snapshot, uint32_t feeder,
                          uint32_t bus, int current, uint32_t threshold,
                          uint8_t trip, const char *name, uint64_t offset) {
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->feeder_id = feeder;
    snapshot->bus_id = bus;
    snapshot->current_a = current;
    snapshot->threshold_a = threshold;
    snapshot->trip_flag = trip;
    snapshot->byte_offset = offset;
    snprintf(snapshot->feeder_name, sizeof(snapshot->feeder_name), "%s", name);
}

static void test_isolation_station(void) {
    const char *path = "/tmp/recwave_tickets.bin";
    remove(path);
    IsoStation *station = iso_station_new(path);
    assert(station != NULL);

    IsoFeederSnapshot snapshot;
    make_snapshot(&snapshot, 1001, 2001, 300, 800, 0, "F1", 11);
    assert(iso_station_set_bus_quota(station, 2001, 2) == RECW_OK);
    IsoTicket ticket;
    assert(iso_evaluate(station, &snapshot, NULL, "T-READY", &ticket) ==
           RECW_OK);
    assert(ticket.decision == ISO_READY);

    make_snapshot(&snapshot, 1001, 2001, 1200, 800, 1, "F1", 22);
    assert(iso_evaluate(station, &snapshot, NULL, "T-FAULT", &ticket) ==
           RECW_OK);
    assert(ticket.decision == ISO_LOCKED_ISOLATION);
    assert(ticket.byte_offset == 22);

    make_snapshot(&snapshot, 1001, 2001, 300, 800, 0, "F1", 33);
    assert(iso_station_set_manual_lock(station, 1001, true) == RECW_OK);
    assert(iso_evaluate(station, &snapshot, NULL, "T-MANUAL", &ticket) ==
           RECW_OK);
    assert(ticket.decision == ISO_MANUAL_HOLD_REVIEW);

    assert(iso_station_set_manual_lock(station, 1001, false) == RECW_OK);
    assert(iso_station_decrement_bus_quota(station, 2001) == RECW_OK);
    assert(iso_station_decrement_bus_quota(station, 2001) == RECW_OK);
    assert(iso_evaluate(station, &snapshot, NULL, "T-QUOTA", &ticket) ==
           RECW_OK);
    assert(ticket.decision == ISO_BUS_TIE_DEFERRED);

    make_snapshot(&snapshot, 1002, 2002, 250, 800, 0, "F2", 44);
    assert(iso_station_set_bus_quota(station, 2002, 1) == RECW_OK);
    assert(iso_evaluate(station, &snapshot, NULL, "T-NEIGHBOR", &ticket) ==
           RECW_OK);
    assert(ticket.decision == ISO_READY);

    IsoFeederSnapshot upstream;
    make_snapshot(&upstream, 1003, 2003, 1500, 900, 1, "F3", 0);
    uint8_t event_payload[sizeof(IsoFeederSnapshot)];
    iso_build_snapshot(event_payload, &upstream);
    RecWaveEvent fake_event = {
        .event_id = 500,
        .fragments = 1,
        .type = RECW_TYPE_DATA,
        .payload = event_payload,
        .payload_size = sizeof(event_payload),
        .start_offset = 7777,
        .end_offset = 7841
    };
    assert(iso_evaluate(station, &upstream, &fake_event, "T-UPSTREAM",
                        &ticket) == RECW_OK);
    assert(ticket.decision == ISO_LOCKED_ISOLATION);
    assert(ticket.byte_offset == 7777);

    const IsoTicket *old = iso_get_ticket(station, "T-FAULT");
    assert(old != NULL && old->decision == ISO_LOCKED_ISOLATION &&
           old->byte_offset == 22);
    assert(iso_evaluate(station, &snapshot, NULL, "T-FAULT", &ticket) ==
           RECW_E_INVALID);

    iso_station_free(station);

    IsoStation *reopened = iso_station_new(path);
    assert(reopened != NULL);
    const IsoTicket *loaded = iso_get_ticket(reopened, "T-FAULT");
    assert(loaded != NULL && loaded->decision == ISO_LOCKED_ISOLATION &&
           loaded->byte_offset == 22);
    assert(iso_ticket_count(reopened) == 6);

    uint8_t wire[sizeof(IsoFeederSnapshot)];
    iso_build_snapshot(wire, &snapshot);
    IsoFeederSnapshot parsed;
    assert(iso_parse_snapshot(wire, sizeof(wire), &parsed) == RECW_OK);
    assert(parsed.feeder_id == snapshot.feeder_id);
    assert(parsed.current_a == snapshot.current_a);
    assert(parsed.byte_offset == snapshot.byte_offset);
    assert(strcmp(parsed.feeder_name, snapshot.feeder_name) == 0);
    iso_station_free(reopened);
    remove(path);
}

int main(void) {
    test_empty_and_chunking();
    test_dirty_frames_and_pseudo_magic();
    test_checkpoint_no_missing_or_duplicate();
    test_legacy_hardcut_regression();
    test_isolation_station();
    puts("all tests passed");
    return 0;
}
