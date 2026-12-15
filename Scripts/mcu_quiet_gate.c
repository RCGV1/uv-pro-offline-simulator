/* Unicorn still executes every instruction. This filter only batches host
 * accounting inside a Python-authorized, event-free interval. */
#include <stdint.h>

typedef void (*slow_hook)(void *, uint64_t, uint32_t, void *);
typedef void (*flash_hook)(void *, int, uint64_t, int, int64_t, void *);

struct gate {
    uint32_t base, end, credit, count;
    uint32_t recent[256];
    const uint8_t *special;
    slow_hook slow;
};

struct flash_guard {
    uint32_t base, end;
    flash_hook invalid_flash;
    int flash_write;
};

uint32_t uvpro_gate_size(void) { return sizeof(struct gate); }

void uvpro_gate_code(void *uc, uint64_t address, uint32_t size, void *user)
{
    struct gate *g = user;
    if (g->credit && g->count < 256 && address >= g->base && address < g->end
        && size <= g->end - address && !g->special[address - g->base]) {
        g->recent[g->count++] = (uint32_t)address;
        --g->credit;
        return;
    }
    g->slow(uc, address, size, user);
}

void uvpro_gate_flash(void *uc, int access, uint64_t address, int size, int64_t value, void *user)
{
    const struct flash_guard *g = user;
    if (access == g->flash_write || address < g->base || address > g->end
        || (uint64_t)size > g->end - address)
        g->invalid_flash(uc, access, address, size, value, user);
}
