/*
 * Shared op-sequence driver for the lwmem harnesses.
 *
 * Every 4 input bytes decode to one operation on a private lwmem_t (the `_ex` API), over a slot
 * table of live pointers. Live allocations are filled with a tag byte and re-checked before every
 * op, so any overlap or corruption between blocks aborts. Sizes are small, or (top bit set) huge
 * values near SIZE_MAX, which reach the length/overflow checks in malloc/calloc/realloc.
 */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lwmem/lwmem.h"

#define NSLOTS 16

typedef struct {
    void* ptr;
    size_t size;
    uint8_t tag;
} slot_t;

static void
slots_check(const slot_t* slots) {
    for (int i = 0; i < NSLOTS; ++i) {
        if (slots[i].ptr != NULL) {
            const uint8_t* p = slots[i].ptr;
            for (size_t j = 0; j < slots[i].size; ++j) {
                if (p[j] != slots[i].tag) {
                    abort(); /* block content was clobbered */
                }
            }
            if (lwmem_get_size_ex(NULL, slots[i].ptr) < slots[i].size) {
                abort(); /* usable size smaller than what was requested */
            }
        }
    }
}

static size_t
decode_size(uint8_t hi, uint8_t lo) {
    if (hi & 0x80) {
        return SIZE_MAX - (size_t)(((hi & 0x7F) << 8) | lo) * 3; /* near SIZE_MAX */
    }
    return (size_t)(((hi & 0x0F) << 8) | lo); /* 0..4095 */
}

static void
slot_set(slot_t* s, void* ptr, size_t size, uint8_t tag, int zeroed) {
    s->ptr = ptr;
    s->size = ptr != NULL ? size : 0;
    s->tag = tag;
    if (ptr != NULL) {
        if (zeroed) {
            for (size_t j = 0; j < size; ++j) {
                if (((uint8_t*)ptr)[j] != 0) {
                    abort(); /* calloc must return zeroed memory */
                }
            }
        }
        memset(ptr, tag, size);
    }
}

/* regions: array of `nregions` descriptors the allocation may be pinned to (may be NULL when 0) */
static void
run_ops(lwmem_t* lw, const lwmem_region_t* regions, size_t nregions, const uint8_t* data, size_t size) {
    slot_t slots[NSLOTS];
    memset(slots, 0, sizeof(slots));

    for (size_t pos = 0; pos + 4 <= size; pos += 4) {
        const uint8_t op = data[pos] & 0x0F, sel = data[pos] >> 4;
        slot_t* s = &slots[data[pos + 1] % NSLOTS];
        const size_t sz = decode_size(data[pos + 2], data[pos + 3]);
        const uint8_t tag = (uint8_t)(pos / 4 + 1);
        const lwmem_region_t* reg = (nregions != 0 && sel != 0) ? &regions[(sel - 1) % nregions] : NULL;
        void* p;

        slots_check(slots);
        switch (op % 7) {
            case 0: /* malloc */
                if (s->ptr == NULL) {
                    slot_set(s, lwmem_malloc_ex(lw, reg, sz), sz, tag, 0);
                }
                break;
            case 1: /* calloc: nitems * size, the product must be overflow-checked by the library */
                if (s->ptr == NULL) {
                    size_t n = (sel & 1) ? 1 + (sz & 7) : 1;
                    size_t each = (sel & 1) ? (sz >> 3) | (sz & 0x8000000000000000ULL ? 0x1000000000000000ULL : 0) : sz;
                    slot_set(s, lwmem_calloc_ex(lw, reg, n, each), each * n, tag, 1);
                }
                break;
            case 2: /* realloc */
                if (s->ptr == NULL || sz != 0) {
                    size_t keep = s->size < sz ? s->size : sz;
                    uint8_t old_tag = s->tag;
                    p = lwmem_realloc_ex(lw, reg, s->ptr, sz);
                    if (p != NULL) { /* success: first `keep` bytes preserved, rest is ours to fill */
                        for (size_t j = 0; j < keep; ++j) {
                            if (((uint8_t*)p)[j] != old_tag) {
                                abort();
                            }
                        }
                        slot_set(s, p, sz, tag, 0);
                    } /* failure leaves the old block intact */
                } else { /* realloc(ptr, 0) frees */
                    lwmem_realloc_ex(lw, reg, s->ptr, 0);
                    s->ptr = NULL;
                    s->size = 0;
                }
                break;
            case 3: /* realloc_s */
                if (sz != 0 || s->ptr == NULL) {
                    size_t keep = s->size < sz ? s->size : sz;
                    uint8_t old_tag = s->tag;
                    if (lwmem_realloc_s_ex(lw, reg, &s->ptr, sz)) {
                        if (s->ptr != NULL) {
                            for (size_t j = 0; j < keep; ++j) {
                                if (((uint8_t*)s->ptr)[j] != old_tag) {
                                    abort();
                                }
                            }
                            slot_set(s, s->ptr, sz, tag, 0);
                        } else {
                            s->size = 0;
                        }
                    }
                }
                break;
            case 4: /* free */
                lwmem_free_ex(lw, s->ptr);
                s->ptr = NULL;
                s->size = 0;
                break;
            case 5: /* free_s */
                lwmem_free_s_ex(lw, &s->ptr);
                s->size = 0;
                break;
            case 6: { /* stats */
                lwmem_stats_t st;
                lwmem_get_stats_ex(lw, &st);
                if (st.mem_available_bytes > st.mem_size_bytes) {
                    abort();
                }
                break;
            }
        }
    }

    slots_check(slots);
    for (int i = 0; i < NSLOTS; ++i) {
        lwmem_free_ex(lw, slots[i].ptr);
    }
}

#endif
