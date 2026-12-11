#ifndef RECWAVE_H
#define RECWAVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Custom relay-recording fragmentation protocol, little-endian:
 *
 *   magic       4 bytes, REC1
 *   type        1 byte,  currently 1 = data, 2 = UTF-8 station nameplate
 *   reserved    1 byte,  must be zero in a conforming frame
 *   length      uint16,  payload length, 1..65535
 *   event_id    uint32
 *   fragment_no uint16,  zero-based index
 *   fragments   uint16,  total fragments, must be >= 1
 *   payload     length bytes
 *   crc32       uint32 over every byte from magic through the last payload
 *
 * Fixed overhead is 20 bytes.  The magic is deliberately permitted inside
 * payloads; only a complete frame with all header and CRC checks is accepted.
 */
#define RECW_MAGIC0 'R'
#define RECW_MAGIC1 'E'
#define RECW_MAGIC2 'C'
#define RECW_MAGIC3 '1'
#define RECW_MAGIC UINT32_C(0x31434552)
#define RECW_HEADER_SIZE 16
#define RECW_CRC_SIZE 4
#define RECW_OVERHEAD 20
#define RECW_MAX_PAYLOAD UINT16_MAX
#define RECW_MAX_FRAGMENTS 4096

#define RECW_TYPE_DATA 1u
#define RECW_TYPE_NAMEPLATE 2u

#define RECW_OK 0
#define RECW_E_INVALID -1
#define RECW_E_LIMIT -2
#define RECW_E_IO -3

typedef struct RecWaveFrame {
    uint8_t type;
    uint16_t length;
    uint32_t event_id;
    uint16_t fragment_no;
    uint16_t fragments;
    const uint8_t *payload;
} RecWaveFrame;

uint32_t recwave_crc32(const uint8_t *data, size_t length);
bool recwave_header_valid(const uint8_t header[RECW_HEADER_SIZE]);
size_t recwave_frame_size(uint16_t payload_length);

/* Builds one complete frame into capacity-limited buffer. */
int recwave_write_frame(uint8_t *out, size_t capacity, size_t *written,
                        uint8_t type, uint32_t event_id,
                        uint16_t fragment_no, uint16_t fragments,
                        const uint8_t *payload, uint16_t length);

/*
 * A reassembled event.  payload is owned by the reassembler and remains valid
 * only until the callback returns, unless the application copies it.
 * start/end_offset are absolute byte offsets in the original byte stream.
 */
typedef struct RecWaveEvent {
    uint32_t event_id;
    uint16_t fragments;
    uint8_t type;
    const uint8_t *payload;
    size_t payload_size;
    uint64_t start_offset;
    uint64_t end_offset;
} RecWaveEvent;

typedef bool (*RecWaveEventFn)(const RecWaveEvent *event, void *user_data);

typedef struct RecWaveStats {
    uint64_t bytes;
    uint64_t valid_frames;
    uint64_t completed_events;
    uint64_t resync_bytes_skipped;
    uint64_t bad_length_or_type;
    uint64_t bad_crc;
    uint64_t bad_fragment;
    uint64_t duplicate_fragments;
    uint64_t validate_ns;
    uint64_t reassembly_ns;
    uint64_t feed_ns;
} RecWaveStats;

typedef struct RecWaveCheckpoint {
    uint64_t committed_offset;
    uint64_t pending_base;
    size_t pending_length;
    size_t pending_capacity;
    uint8_t *pending_bytes;
} RecWaveCheckpoint;

typedef struct RecWaveConfig {
    size_t max_events;
    size_t max_event_bytes;
    RecWaveEventFn event_fn;
    void *user_data;
} RecWaveConfig;

typedef struct RecWaveDecoder RecWaveDecoder;

RecWaveDecoder *recwave_decoder_new(const RecWaveConfig *config);
void recwave_decoder_free(RecWaveDecoder *decoder);

/*
 * Feeds bytes from a stream.  base_offset is the absolute offset of data[0].
 * Normal continuous feeding uses the previous feed's base_offset + length.
 * After restarting from a checkpoint, a caller may include earlier overlap
 * bytes; fully committed frames ending at or before resume_offset are ignored.
 */
int recwave_decoder_feed(RecWaveDecoder *decoder, const uint8_t *data,
                         size_t length, uint64_t base_offset,
                         uint64_t resume_offset);
int recwave_decoder_get_checkpoint(const RecWaveDecoder *decoder,
                                   RecWaveCheckpoint *checkpoint);
void recwave_checkpoint_free(RecWaveCheckpoint *checkpoint);
int recwave_decoder_feed_checkpoint(RecWaveDecoder *decoder,
                                    const RecWaveCheckpoint *checkpoint);
int recwave_decoder_feed_after_checkpoint(RecWaveDecoder *decoder,
                                          const uint8_t *data, size_t length,
                                          uint64_t base_offset);

/*
 * Checkpoint is the absolute end offset of the last fully reassembled and
 * emitted event.  It is always an event boundary, even if the caller later
 * stops in the middle of a frame.
 */
uint64_t recwave_decoder_checkpoint(const RecWaveDecoder *decoder);
const RecWaveStats *recwave_decoder_stats(const RecWaveDecoder *decoder);

/*
 * Independent legacy-style scanner for regression demonstration.  It scans
 * for magic and cuts at every occurrence, so payload-embedded magic splits a
 * valid frame and the resulting CRC failure makes the event disappear.
 */
size_t recwave_legacy_hardcut_events(const uint8_t *data, size_t length,
                                     uint32_t *event_ids,
                                     size_t event_id_capacity);

#ifdef __cplusplus
}
#endif
#endif
