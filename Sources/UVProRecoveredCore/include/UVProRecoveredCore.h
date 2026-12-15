#ifndef UVPRO_RECOVERED_CORE_H
#define UVPRO_RECOVERED_CORE_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bounded reconstruction of v147 scatter initializer at target 0x08003a92.
 * It operates on supplied buffers only. It is not a bootloader or flash writer.
 * Returns 0 on success, 1 for truncated source, 2 for destination overflow,
 * 3 for an invalid token/back-reference, 4 for invalid buffer arguments.
 * Source and destination must not overlap. Discard partial output on failure.
 */
int uvp_scatter_decode(const uint8_t *source, size_t source_bytes,
                       uint8_t *destination, size_t destination_bytes,
                       size_t *source_consumed);

typedef struct {
    size_t offset, body_offset, body_bytes, next_offset;
    uint8_t opcode;
} uvp_display_record;

typedef struct {
    size_t offset, bytes;
    int x, y;
} uvp_display_text_span;

/* Reconstructed from the record loop at 0x080132f0, with added bounds checks.
 * 0 = record, 1 = clean end, 2 = truncated, 3 = invalid.
 */
int uvp_display_next(const uint8_t *stream, size_t bytes, size_t offset, uvp_display_record *record);
/* Text-bearing opcodes 0x19..0x1c. 4 = not a supported text opcode. */
int uvp_display_text(const uint8_t *stream, size_t bytes, const uvp_display_record *record, uvp_display_text_span *text);
/* Length-preserving ASCII edit at a record boundary; validates the entire stream
 * before modifying it and fills unused text bytes with spaces. Replacement must
 * not overlap stream. This function does not construct or write firmware images.
 */
int uvp_display_replace_ascii(uint8_t *stream, size_t bytes, size_t record_offset,
                               const uint8_t *replacement, size_t replacement_bytes);

typedef struct { size_t payload_offset, payload_bytes, frame_bytes; uint16_t header; } uvp_link_frame;
/* CSR-to-MCU internal UART framing, NOT the phone's GAIA framing.
 * 0 = valid, 2 = truncated, 3 = invalid/oversize, 5 = checksum, 6 = no checksum flag.
 */
int uvp_link_decode(const uint8_t *data, size_t bytes, uvp_link_frame *frame);
uint8_t uvp_payload_xor(const uint8_t *data, size_t bytes);

typedef struct {
    uint8_t bytes[512];
    uint16_t used;
    uint8_t last_sequence, sequence_gaps, busy;
} uvp_drawing_buffer;
/* Reconstructed v147 internal command 0x0d acceptance (0x080170f8).
 * 0 = consumed, 1 = retry without mutation, 3 = invalid arguments/oversize.
 * Payload includes opcode and sequence byte. Data may split drawing records.
 * Added safety checks reject chunks >512 rather than reproducing stock discard
 * behavior on an oversized chunk when the buffer is empty. Payload must not
 * overlap state. This is not a UART driver or a complete display scheduler.
 */
int uvp_drawing_accept(uvp_drawing_buffer *state, const uint8_t *payload, size_t bytes);

typedef struct {
    uint32_t opcode_word, default_target;
    const uint16_t *relative_words;
    size_t count;
} uvp_vm_switch;
/* Recovered CMP/BCC/table-LD/BRXL routing on a supplied, normalized index.
 * Addresses and offsets are XAP words, not bytes. 0 = case, 1 = default,
 * 3 = invalid metadata/target. Output is unchanged on error. This does not
 * execute a VM target; the v147 constant-memory mapping remains inferred.
 * relative_words must provide at least count readable words.
 */
int uvp_vm_switch_target(const uvp_vm_switch *table, uint16_t index,
                         size_t code_words, uint32_t *target);
/* Decode the observed high-word/low-word 24-bit VM code-pointer format.
 * Returns 0 on a valid in-image target, 3 otherwise. No call is executed.
 */
int uvp_vm_code_pointer(uint16_t high_word, uint16_t low_word,
                        size_t code_words, uint32_t *target);

typedef struct { size_t offset; uint8_t category, code; } uvp_avdtp_error;
/* Bounded reconstruction of VM word 0x035e25, not a general standards validator.
 * Returns 1 = accepted, 0 = rejected with category/code, -1 = invalid API input.
 * reconfigure forbids transport where normal validation requires it;
 * skip_presence skips final transport/codec-presence checks; allow_unknown
 * permits unrecognized categories. These names are inferred from caller usage.
 * Added 65535-byte limit and bounds checks do not validate the native VM ABI.
 * error must point to a writable object that does not overlap data.
 */
int uvp_v147_avdtp_caps(const uint8_t *data, size_t bytes,
                        int reconfigure, int skip_presence, int allow_unknown,
                        uvp_avdtp_error *error);

#ifdef __cplusplus
}
#endif
#endif
