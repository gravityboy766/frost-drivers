#ifndef FROST_READ_PROTOCOL_H
#define FROST_READ_PROTOCOL_H
#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
typedef __u64 frost_read_u64;
typedef __s64 frost_read_s64;
typedef __u32 frost_read_u32;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint64_t frost_read_u64;
typedef int64_t frost_read_s64;
typedef uint32_t frost_read_u32;
#endif

#define FROST_READ_ABI 1u
#define FROST_READ_LIMIT 65536u
#define FROST_BATCH_LIMIT 64u
#define FROST_BATCH_BYTES 1048576u
#define FROST_READ_RESET_STATS 1u
#define FROST_READ_TIMING 2u

struct frost_read_entry {
    frost_read_u64 addr;
    frost_read_u64 size;
    frost_read_u64 buf;
    frost_read_s64 result;
};

struct frost_read_batch {
    frost_read_u64 entries;
    frost_read_u32 count;
    frost_read_u32 flags;
};

struct frost_read_config {
    frost_read_u32 reuse;
    frost_read_u32 flags;
};

struct frost_read_stats {
    frost_read_u32 abi;
    frost_read_u32 reuse;
    frost_read_u64 capacity;
    frost_read_u64 elapsed_ns;
    frost_read_u64 single_calls;
    frost_read_u64 batch_calls;
    frost_read_u64 items;
    frost_read_u64 requested_bytes;
    frost_read_u64 copied_bytes;
    frost_read_u64 full_items;
    frost_read_u64 partial_items;
    frost_read_u64 failed_items;
    frost_read_u64 rejected_calls;
    frost_read_u64 allocations;
    frost_read_u64 reuses;
    frost_read_u64 single_ns;
    frost_read_u64 batch_ns;
    frost_read_u64 single_max_ns;
    frost_read_u64 batch_max_ns;
    frost_read_u64 wait_ns;
    frost_read_u64 wait_max_ns;
    frost_read_u64 memory_ns;
    frost_read_u64 copy_ns;
    frost_read_u64 buffer_ns;
    frost_read_u64 histogram[2][8];
};

#define FROST_IOC_READ_BATCH _IOWR('F', 15, struct frost_read_batch)
#define FROST_IOC_READ_STATS _IOR('F', 16, struct frost_read_stats)
#define FROST_IOC_READ_CONFIG _IOW('F', 17, struct frost_read_config)
#endif
