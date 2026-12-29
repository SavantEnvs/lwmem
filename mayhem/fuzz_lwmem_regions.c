/* Region-layout harness: fuzz-chosen, possibly invalid region list for lwmem_assignmem_ex, then ops. */
#include "fuzz_common.h"

static uint8_t heap[1 << 16] __attribute__((aligned(16)));

int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    lwmem_region_t regions[5];
    size_t n = 0, pos = 1;
    if (size < 1 + 8) {
        return -1;
    }
    /* up to 4 regions: 3 bytes each = start offset (16 bits) + size (8 bits, in 16-byte units, 0 => 4 KiB) */
    for (; n < (size_t)(data[0] & 3) + 1 && pos + 3 <= size; ++n, pos += 3) {
        size_t off = (size_t)data[pos] | ((size_t)data[pos + 1] << 8);
        size_t len = data[pos + 2] ? (size_t)data[pos + 2] * 16 : 4096;
        regions[n].start_addr = heap + off;
        regions[n].size = len;
        if (off + len > sizeof(heap)) {
            return -1; /* must stay inside the buffer we own: lwmem trusts region memory is valid */
        }
    }
    regions[n].start_addr = NULL;
    regions[n].size = 0;

    lwmem_t lw;
    memset(&lw, 0, sizeof(lw));
    size_t used = lwmem_assignmem_ex(&lw, regions);
    if (used == 0) {
        return -1; /* library rejected the layout */
    }
    run_ops(&lw, regions, n, data + pos, size - pos);
    return 0;
}
