#include "isolation.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct LockNode {
    uint32_t feeder_id;
    bool locked;
} LockNode;

typedef struct QuotaNode {
    uint32_t bus_id;
    uint32_t spare;
} QuotaNode;

typedef struct TicketNode {
    IsoTicket ticket;
    struct TicketNode *next;
} TicketNode;

struct IsoStation {
    char *path;
    LockNode *locks;
    size_t lock_count;
    size_t lock_capacity;
    QuotaNode *quotas;
    size_t quota_count;
    size_t quota_capacity;
    TicketNode *tickets;
    size_t ticket_count;
};

static uint32_t load_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t load_u64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; --i)
        value = (value << 8) | p[i];
    return value;
}

static void store_u32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void store_u64(uint8_t *p, uint64_t value) {
    for (int i = 0; i < 8; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static void copy_fixed(char *dst, size_t capacity, const char *src) {
    memset(dst, 0, capacity);
    if (src == NULL)
        return;
    size_t n = strlen(src);
    if (n >= capacity)
        n = capacity - 1;
    memcpy(dst, src, n);
}

const char *iso_decision_name(IsoDecision decision) {
    switch (decision) {
    case ISO_READY:
        return "READY";
    case ISO_LOCKED_ISOLATION:
        return "LOCKED_ISOLATION";
    case ISO_MANUAL_HOLD_REVIEW:
        return "MANUAL_HOLD_REVIEW";
    case ISO_BUS_TIE_DEFERRED:
        return "BUS_TIE_DEFERRED";
    default:
        return "UNKNOWN";
    }
}

IsoStation *iso_station_new(const char *ticket_path) {
    IsoStation *station = calloc(1, sizeof(*station));
    if (station == NULL)
        return NULL;
    if (ticket_path != NULL) {
        station->path = strdup(ticket_path);
        if (station->path == NULL) {
            free(station);
            return NULL;
        }

        FILE *file = fopen(ticket_path, "rb");
        if (file != NULL) {
            uint64_t magic = 0;
            uint32_t version = 0;
            uint64_t count = 0;
            bool valid = fread(&magic, sizeof(magic), 1, file) == 1 &&
                         fread(&version, sizeof(version), 1, file) == 1 &&
                         fread(&count, sizeof(count), 1, file) == 1;
            if (valid && magic == ISO_TICKET_MAGIC &&
                version == ISO_TICKET_VERSION) {
                for (uint64_t i = 0; valid && i < count; ++i) {
                    TicketNode *node = calloc(1, sizeof(*node));
                    valid = node != NULL &&
                            fread(&node->ticket, sizeof(node->ticket), 1, file) == 1;
                    if (valid) {
                        node->next = station->tickets;
                        station->tickets = node;
                        station->ticket_count++;
                    } else {
                        free(node);
                    }
                }
            }
            fclose(file);
        }
    }
    return station;
}

void iso_station_free(IsoStation *station) {
    if (station == NULL)
        return;
    TicketNode *node = station->tickets;
    while (node != NULL) {
        TicketNode *next = node->next;
        free(node);
        node = next;
    }
    free(station->locks);
    free(station->quotas);
    free(station->path);
    free(station);
}

static LockNode *find_lock(IsoStation *station, uint32_t feeder_id) {
    for (size_t i = 0; i < station->lock_count; ++i) {
        if (station->locks[i].feeder_id == feeder_id)
            return &station->locks[i];
    }
    return NULL;
}

static QuotaNode *find_quota(IsoStation *station, uint32_t bus_id) {
    for (size_t i = 0; i < station->quota_count; ++i) {
        if (station->quotas[i].bus_id == bus_id)
            return &station->quotas[i];
    }
    return NULL;
}

int iso_station_set_manual_lock(IsoStation *station, uint32_t feeder_id,
                                bool locked) {
    if (station == NULL)
        return RECW_E_INVALID;
    LockNode *node = find_lock(station, feeder_id);
    if (node == NULL) {
        if (station->lock_count == station->lock_capacity) {
            size_t next = station->lock_capacity == 0 ? 8 : station->lock_capacity * 2;
            LockNode *grown = realloc(station->locks, next * sizeof(*grown));
            if (grown == NULL)
                return RECW_E_LIMIT;
            station->locks = grown;
            station->lock_capacity = next;
        }
        node = &station->locks[station->lock_count++];
        node->feeder_id = feeder_id;
        node->locked = false;
    }
    node->locked = locked;
    return RECW_OK;
}

int iso_station_set_bus_quota(IsoStation *station, uint32_t bus_id,
                              uint32_t spare_operations) {
    if (station == NULL)
        return RECW_E_INVALID;
    QuotaNode *node = find_quota(station, bus_id);
    if (node == NULL) {
        if (station->quota_count == station->quota_capacity) {
            size_t next = station->quota_capacity == 0 ? 8 : station->quota_capacity * 2;
            QuotaNode *grown = realloc(station->quotas, next * sizeof(*grown));
            if (grown == NULL)
                return RECW_E_LIMIT;
            station->quotas = grown;
            station->quota_capacity = next;
        }
        node = &station->quotas[station->quota_count++];
        node->bus_id = bus_id;
        node->spare = 0;
    }
    node->spare = spare_operations;
    return RECW_OK;
}

int iso_station_decrement_bus_quota(IsoStation *station, uint32_t bus_id) {
    if (station == NULL)
        return RECW_E_INVALID;
    QuotaNode *node = find_quota(station, bus_id);
    if (node == NULL || node->spare == 0)
        return RECW_E_LIMIT;
    node->spare--;
    return RECW_OK;
}

bool iso_station_get_manual_lock(const IsoStation *station, uint32_t feeder_id) {
    if (station == NULL)
        return false;
    for (size_t i = 0; i < station->lock_count; ++i) {
        if (station->locks[i].feeder_id == feeder_id)
            return station->locks[i].locked;
    }
    return false;
}

int iso_station_get_bus_quota(const IsoStation *station, uint32_t bus_id,
                              uint32_t *spare_operations) {
    if (station == NULL || spare_operations == NULL)
        return RECW_E_INVALID;
    for (size_t i = 0; i < station->quota_count; ++i) {
        if (station->quotas[i].bus_id == bus_id) {
            *spare_operations = station->quotas[i].spare;
            return RECW_OK;
        }
    }
    *spare_operations = 0;
    return RECW_OK;
}

int iso_parse_snapshot(const uint8_t *payload, size_t length,
                       IsoFeederSnapshot *out) {
    if (payload == NULL || out == NULL || length != sizeof(IsoFeederSnapshot))
        return RECW_E_INVALID;
    memset(out, 0, sizeof(*out));
    out->feeder_id = load_u32(payload);
    out->bus_id = load_u32(payload + 4);
    out->current_a = (int32_t)load_u32(payload + 8);
    out->threshold_a = load_u32(payload + 12);
    out->trip_flag = payload[16];
    memcpy(out->reserved, payload + 17, sizeof(out->reserved));
    out->byte_offset = load_u64(payload + 24);
    memcpy(out->feeder_name, payload + 32, ISO_NAME_MAX);
    return RECW_OK;
}

void iso_build_snapshot(uint8_t out[sizeof(IsoFeederSnapshot)],
                        const IsoFeederSnapshot *snapshot) {
    memset(out, 0, sizeof(IsoFeederSnapshot));
    store_u32(out, snapshot->feeder_id);
    store_u32(out + 4, snapshot->bus_id);
    store_u32(out + 8, (uint32_t)snapshot->current_a);
    store_u32(out + 12, snapshot->threshold_a);
    out[16] = snapshot->trip_flag ? 1 : 0;
    memcpy(out + 17, snapshot->reserved, sizeof(snapshot->reserved));
    store_u64(out + 24, snapshot->byte_offset);
    memcpy(out + 32, snapshot->feeder_name, ISO_NAME_MAX);
}

static int persist_tickets(const IsoStation *station) {
    if (station->path == NULL)
        return RECW_OK;
    char temporary[512];
    int n = snprintf(temporary, sizeof(temporary), "%s.tmp", station->path);
    if (n <= 0 || (size_t)n >= sizeof(temporary))
        return RECW_E_LIMIT;

    FILE *file = fopen(temporary, "wb");
    if (file == NULL)
        return RECW_E_IO;
    uint64_t magic = ISO_TICKET_MAGIC;
    uint32_t version = ISO_TICKET_VERSION;
    uint64_t count = station->ticket_count;
    bool ok = fwrite(&magic, sizeof(magic), 1, file) == 1 &&
              fwrite(&version, sizeof(version), 1, file) == 1 &&
              fwrite(&count, sizeof(count), 1, file) == 1;
    for (TicketNode *node = station->tickets; ok && node != NULL;
         node = node->next) {
        ok = fwrite(&node->ticket, sizeof(node->ticket), 1, file) == 1;
    }
    if (ok && fclose(file) != 0)
        return RECW_E_IO;
    if (!ok) {
        fclose(file);
        remove(temporary);
        return RECW_E_IO;
    }
    return rename(temporary, station->path) == 0 ? RECW_OK : RECW_E_IO;
}

const IsoTicket *iso_get_ticket(IsoStation *station, const char *ticket_no) {
    if (station == NULL || ticket_no == NULL)
        return NULL;
    for (TicketNode *node = station->tickets; node != NULL; node = node->next) {
        if (strncmp(node->ticket.ticket_no, ticket_no,
                    ISO_TICKET_NO_MAX) == 0)
            return &node->ticket;
    }
    return NULL;
}

size_t iso_ticket_count(const IsoStation *station) {
    return station == NULL ? 0 : station->ticket_count;
}

int iso_evaluate(IsoStation *station, const IsoFeederSnapshot *snapshot,
                 const RecWaveEvent *event, const char *ticket_no,
                 IsoTicket *out) {
    if (station == NULL || snapshot == NULL || ticket_no == NULL ||
        iso_get_ticket(station, ticket_no) != NULL)
        return RECW_E_INVALID;

    bool fault = snapshot->current_a > (int32_t)snapshot->threshold_a &&
                 snapshot->trip_flag;
    bool manual = iso_station_get_manual_lock(station, snapshot->feeder_id);
    uint32_t quota = 0;
    iso_station_get_bus_quota(station, snapshot->bus_id, &quota);

    IsoDecision decision;
    if (fault)
        decision = ISO_LOCKED_ISOLATION;
    else if (manual)
        decision = ISO_MANUAL_HOLD_REVIEW;
    else if (quota == 0)
        decision = ISO_BUS_TIE_DEFERRED;
    else
        decision = ISO_READY;

    TicketNode *node = calloc(1, sizeof(*node));
    if (node == NULL)
        return RECW_E_LIMIT;
    IsoTicket *ticket = &node->ticket;
    copy_fixed(ticket->ticket_no, sizeof(ticket->ticket_no), ticket_no);
    ticket->feeder_id = snapshot->feeder_id;
    ticket->bus_id = snapshot->bus_id;
    ticket->current_a = snapshot->current_a;
    ticket->threshold_a = snapshot->threshold_a;
    ticket->trip_flag = snapshot->trip_flag ? 1 : 0;
    ticket->decision = decision;
    ticket->byte_offset = event != NULL ? event->start_offset
                                        : snapshot->byte_offset;
    ticket->issued_at_unix = (uint64_t)time(NULL);
    copy_fixed(ticket->feeder_name, sizeof(ticket->feeder_name),
               snapshot->feeder_name);

    int rc;
    node->next = station->tickets;
    station->tickets = node;
    station->ticket_count++;
    rc = persist_tickets(station);
    if (rc != RECW_OK)
        return rc;
    if (out != NULL)
        *out = *ticket;
    return RECW_OK;
}
