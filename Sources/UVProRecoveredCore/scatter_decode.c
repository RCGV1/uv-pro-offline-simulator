#include "UVProRecoveredCore.h"

int uvp_scatter_decode(const uint8_t *source, size_t source_bytes,
                       uint8_t *destination, size_t destination_bytes,
                       size_t *source_consumed)
{
    size_t input = 0;
    size_t output = 0;
    if (source_consumed == NULL) return 4;
    *source_consumed = 0;
    if ((source == NULL && source_bytes != 0) ||
        (destination == NULL && destination_bytes != 0)) return 4;

    while (output < destination_bytes) {
        if (input == source_bytes) return 1;
        const uint8_t token = source[input++];
        size_t literals = token & 7u;
        size_t run = token >> 4;
        if (literals == 0) {
            if (input == source_bytes) return 1;
            literals = source[input++];
        }
        if (run == 0) {
            if (input == source_bytes) return 1;
            run = source[input++];
        }
        if (literals == 0) return 3;
        --literals;
        if (literals > source_bytes - input) return 1;
        if (literals > destination_bytes - output) return 2;
        while (literals-- != 0) destination[output++] = source[input++];

        if ((token & 8u) != 0) {
            if (input == source_bytes) return 1;
            const size_t distance = source[input++];
            if (distance == 0 || distance > output) return 3;
            run += 2;
            if (run > destination_bytes - output) return 2;
            /* Bytewise copy intentionally supports overlapping matches. */
            while (run-- != 0) {
                destination[output] = destination[output - distance];
                ++output;
            }
        } else {
            if (run > destination_bytes - output) return 2;
            while (run-- != 0) destination[output++] = 0;
        }
    }
    *source_consumed = input;
    return 0;
}
