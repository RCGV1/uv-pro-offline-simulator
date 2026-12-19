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

struct gpio_batch {
    uint32_t count;
    uint32_t writes[512];
    int write_access;
    flash_hook slow;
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

uint32_t uvpro_gate_gpio_size(void) { return sizeof(struct gpio_batch); }

void uvpro_gate_mmio(void *uc, int access, uint64_t address, int size, int64_t value, void *user)
{
    struct gpio_batch *batch = user;
    if (access == batch->write_access && size == 4 && batch->count < 256) {
        /* The same event-free GPIO output writes recognized by the Python hook. */
        switch (address) {
            case 0x4001080c: case 0x40010810: case 0x40010814:
            case 0x40010c0c: case 0x40010c10: case 0x40010c14:
                batch->writes[2 * batch->count] = (uint32_t)address;
                batch->writes[2 * batch->count + 1] = (uint32_t)value;
                ++batch->count;
                return;
        }
    }
    batch->slow(uc, access, address, size, value, user);
}

/* Replay only the output registers admitted by uvpro_gate_mmio. Configuration
 * changes and reads already drain the queue. The caller checks output modes.
 * out[0..1] are the final port values; each subsequent word is one WR rising
 * edge, with the data/command level in bit 8 and the bus byte in bits 0..7. */
uint32_t uvpro_gate_lcd(const struct gpio_batch *batch, uint16_t a, uint16_t b,
                        uint16_t out[258])
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < batch->count; ++i) {
        uint32_t address = batch->writes[2 * i];
        uint32_t value = batch->writes[2 * i + 1];
        uint16_t *port = (address & 0x400) ? &b : &a;
        uint16_t old = *port;
        switch (address & 0x3ff) {
            case 12: *port = (uint16_t)value; break;
            case 16: *port = (uint16_t)((old & ~(value >> 16)) | value); break;
            case 20: *port = (uint16_t)(old & ~value); break;
        }
        if (port == &b && !(old & 2) && (b & 2))
            out[2 + n++] = (uint16_t)((a & 0xff) | ((b & 4) << 6));
    }
    out[0] = a;
    out[1] = b;
    return n;
}
