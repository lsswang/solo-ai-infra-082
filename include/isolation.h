#ifndef ISOLATION_H
#define ISOLATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "recwave.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISO_NAME_MAX 32
#define ISO_TICKET_NO_MAX 32
#define ISO_TICKET_MAGIC UINT64_C(0x315741544f534921) /* !ISOTAW1 */
#define ISO_TICKET_VERSION 1u

/*
 * Fixed 64-byte application snapshot carried by reassembled REC1 events.
 * All numeric fields are little-endian on the wire and native in memory.
 */
typedef struct IsoFeederSnapshot {
    uint32_t feeder_id;
    uint32_t bus_id;
    int32_t current_a;
    uint32_t threshold_a;
    uint8_t trip_flag;
    uint8_t reserved[7];
    uint64_t byte_offset;
    char feeder_name[ISO_NAME_MAX];
} IsoFeederSnapshot;

_Static_assert(sizeof(IsoFeederSnapshot) == 64, "snapshot ABI must stay fixed");

typedef enum IsoDecision {
    ISO_READY = 1,
    ISO_LOCKED_ISOLATION = 2,
    ISO_MANUAL_HOLD_REVIEW = 3,
    ISO_BUS_TIE_DEFERRED = 4
} IsoDecision;

typedef struct IsoTicket {
    char ticket_no[ISO_TICKET_NO_MAX];
    uint32_t feeder_id;
    uint32_t bus_id;
    int32_t current_a;
    uint32_t threshold_a;
    uint8_t trip_flag;
    IsoDecision decision;
    uint64_t byte_offset;
    uint64_t issued_at_unix;
    char feeder_name[ISO_NAME_MAX];
} IsoTicket;

typedef struct IsoStation IsoStation;

IsoStation *iso_station_new(const char *ticket_path);
void iso_station_free(IsoStation *station);

/* Downstream local controls.  Changing these never mutates issued tickets. */
int iso_station_set_manual_lock(IsoStation *station, uint32_t feeder_id,
                                bool locked);
int iso_station_set_bus_quota(IsoStation *station, uint32_t bus_id,
                              uint32_t spare_operations);
int iso_station_decrement_bus_quota(IsoStation *station, uint32_t bus_id);
bool iso_station_get_manual_lock(const IsoStation *station, uint32_t feeder_id);
int iso_station_get_bus_quota(const IsoStation *station, uint32_t bus_id,
                              uint32_t *spare_operations);

int iso_parse_snapshot(const uint8_t *payload, size_t length,
                       IsoFeederSnapshot *out);
void iso_build_snapshot(uint8_t out[sizeof(IsoFeederSnapshot)],
                        const IsoFeederSnapshot *snapshot);

/*
 * Evaluates the current upstream snapshot plus local downstream controls and
 * issues an immutable operation ticket.  event may be NULL for a local-only
 * review, but normally carries the stream offset from the decoder.
 */
int iso_evaluate(IsoStation *station, const IsoFeederSnapshot *snapshot,
                 const RecWaveEvent *event, const char *ticket_no,
                 IsoTicket *out);

/* Reads a historical ticket.  The pointer is stable until station teardown. */
const IsoTicket *iso_get_ticket(IsoStation *station, const char *ticket_no);
size_t iso_ticket_count(const IsoStation *station);

const char *iso_decision_name(IsoDecision decision);

#ifdef __cplusplus
}
#endif
#endif
