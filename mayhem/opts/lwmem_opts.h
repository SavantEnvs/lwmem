/* lwmem options used by the Mayhem fuzz harnesses: full allocator, statistics on, no OS. */
#ifndef LWMEM_OPTS_HDR_H
#define LWMEM_OPTS_HDR_H

#define LWMEM_CFG_OS           0
#define LWMEM_CFG_FULL         1
/* lwmem_block_t holds pointers + size_t: on the 64-bit host the alignment must be 8 (the default 4 is for 32-bit MCUs) */
#define LWMEM_CFG_ALIGN_NUM    8
#define LWMEM_CFG_ENABLE_STATS 1
#define LWMEM_CFG_CLEAN_MEMORY 0

#endif /* LWMEM_OPTS_HDR_H */
