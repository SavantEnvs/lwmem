/* Op-sequence harness: malloc/calloc/realloc/free over one region of fuzz-chosen size. */
#include "fuzz_common.h"

static uint8_t heap[1 << 16] __attribute__((aligned(16)));

int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static const size_t region_sizes[4] = {256, 2048, 16384, sizeof(heap)};
    if (size < 5) {
        return -1;
    }
    lwmem_t lw;
    memset(&lw, 0, sizeof(lw));
    lwmem_region_t regions[2] = {{heap, region_sizes[data[0] & 3]}, {NULL, 0}};
    if (lwmem_assignmem_ex(&lw, regions) == 0) {
        return -1;
    }
    run_ops(&lw, regions, 1, data + 1, size - 1);
    return 0;
}
