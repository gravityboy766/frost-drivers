#ifndef FROST_READ_CORE_H
#define FROST_READ_CORE_H

static void frost_reset_read_stats(struct frost_ctx *ctx)
{
    memset(&ctx->read_stats, 0, sizeof(ctx->read_stats));
    ctx->read_started_ns = ktime_get_ns();
}

static long frost_read_one(struct frost_ctx *ctx, u64 address, u64 size, u64 output)
{
    struct frost_read_stats *stats = &ctx->read_stats;
    void *buffer;
    u64 started;
    size_t not_copied;
    bool temporary = !ctx->read_reuse;
    int count;

    stats->items++;
    if (!size || size > FROST_READ_LIMIT) {
        stats->failed_items++;
        return -EINVAL;
    }
    stats->requested_bytes += size;
    if (!ctx->task) {
        stats->failed_items++;
        return -ENODEV;
    }
    if (!p_access_process_vm) {
        stats->failed_items++;
        return -ENOSYS;
    }
    started = ctx->read_timing ? ktime_get_ns() : 0;
    if (temporary) {
        buffer = kmalloc(size, GFP_KERNEL);
        if (buffer)
            stats->allocations++;
    } else {
        if (ctx->read_capacity < size) {
            size_t capacity = 4096;
            void *replacement;

            while (capacity < size)
                capacity *= 2;
            replacement = kvmalloc(capacity, GFP_KERNEL);
            if (!replacement) {
                if (started) stats->buffer_ns += ktime_get_ns() - started;
                stats->failed_items++;
                return -ENOMEM;
            }
            kvfree(ctx->read_buffer);
            ctx->read_buffer = replacement;
            ctx->read_capacity = capacity;
            stats->allocations++;
        } else {
            stats->reuses++;
        }
        buffer = ctx->read_buffer;
    }
    if (started) stats->buffer_ns += ktime_get_ns() - started;
    if (!buffer) {
        stats->failed_items++;
        return -ENOMEM;
    }
    started = ctx->read_timing ? ktime_get_ns() : 0;
    count = frost_w_access_process_vm(ctx->task, address, buffer, size, 0);
    if (started) stats->memory_ns += ktime_get_ns() - started;
    if (count > 0) {
        started = ctx->read_timing ? ktime_get_ns() : 0;
        not_copied = copy_to_user((void __user *)(unsigned long)output, buffer, count);
        if (started) stats->copy_ns += ktime_get_ns() - started;
        stats->copied_bytes += count - not_copied;
        if (not_copied) {
            if (temporary)
                kfree(buffer);
            stats->failed_items++;
            return -EFAULT;
        }
    }
    if (temporary)
        kfree(buffer);
    if (count > 0 && (u64)count == size)
        stats->full_items++;
    else if (count > 0)
        stats->partial_items++;
    else
        stats->failed_items++;
    return count;
}

static long frost_do_read(struct frost_ctx *ctx, unsigned long arg)
{
    struct frost_rw request;

    if (copy_from_user(&request, (void __user *)arg, sizeof(request))) {
        ctx->read_stats.rejected_calls++;
        return -EFAULT;
    }
    return frost_read_one(ctx, request.addr, request.size, request.buf);
}

static long frost_do_read_batch(struct frost_ctx *ctx, unsigned long arg)
{
    struct frost_read_batch batch;
    u64 total = 0;
    size_t bytes;
    unsigned int i;

    if (copy_from_user(&batch, (void __user *)arg, sizeof(batch))) {
        ctx->read_stats.rejected_calls++;
        return -EFAULT;
    }
    if (!batch.count || batch.count > FROST_BATCH_LIMIT || batch.flags) {
        ctx->read_stats.rejected_calls++;
        return -EINVAL;
    }
    bytes = batch.count * sizeof(struct frost_read_entry);
    if (batch.entries > ~(u64)0 - bytes) {
        ctx->read_stats.rejected_calls++;
        return -EINVAL;
    }
    if (copy_from_user(ctx->read_entries,
                       (void __user *)(unsigned long)batch.entries, bytes)) {
        ctx->read_stats.rejected_calls++;
        return -EFAULT;
    }
    for (i = 0; i < batch.count; i++) {
        struct frost_read_entry *entry = &ctx->read_entries[i];
        u64 end;

        entry->result = -EINVAL;
        if (!entry->size || entry->size > FROST_READ_LIMIT ||
            entry->buf > ~(u64)0 - entry->size)
            continue;
        end = entry->buf + entry->size;
        if (entry->buf < batch.entries + bytes && end > batch.entries)
            continue;
        if (entry->size > FROST_BATCH_BYTES - total) {
            ctx->read_stats.rejected_calls++;
            return -E2BIG;
        }
        total += entry->size;
        entry->result = 0;
    }
    for (i = 0; i < batch.count; i++) {
        struct frost_read_entry *entry = &ctx->read_entries[i];

        if (entry->result) {
            ctx->read_stats.items++;
            ctx->read_stats.failed_items++;
            continue;
        }
        entry->result = frost_read_one(ctx, entry->addr, entry->size, entry->buf);
    }
    if (copy_to_user((void __user *)(unsigned long)batch.entries,
                     ctx->read_entries, bytes)) {
        ctx->read_stats.rejected_calls++;
        return -EFAULT;
    }
    return 0;
}

static long frost_do_read_stats(struct frost_ctx *ctx, unsigned long arg)
{
    struct frost_read_stats snapshot = ctx->read_stats;

    snapshot.abi = FROST_READ_ABI;
    snapshot.reuse = ctx->read_reuse;
    snapshot.capacity = ctx->read_capacity;
    snapshot.elapsed_ns = ktime_get_ns() - ctx->read_started_ns;
    return copy_to_user((void __user *)arg, &snapshot, sizeof(snapshot)) ? -EFAULT : 0;
}

static long frost_do_read_config(struct frost_ctx *ctx, unsigned long arg)
{
    struct frost_read_config config;

    if (copy_from_user(&config, (void __user *)arg, sizeof(config)))
        return -EFAULT;
    if (config.reuse > 1 || config.flags & ~(FROST_READ_RESET_STATS | FROST_READ_TIMING))
        return -EINVAL;
    ctx->read_reuse = config.reuse != 0;
    ctx->read_timing = (config.flags & FROST_READ_TIMING) != 0;
    if (config.flags & FROST_READ_RESET_STATS)
        frost_reset_read_stats(ctx);
    return 0;
}

static void frost_finish_read(struct frost_ctx *ctx, unsigned int command,
                               u64 started, u64 acquired)
{
    struct frost_read_stats *stats = &ctx->read_stats;
    u64 elapsed = ktime_get_ns() - started;
    u64 waited = acquired - started;
    unsigned int kind = command == FROST_IOC_READ_BATCH;
    unsigned int bucket;
    const u64 limits[] = {1000, 5000, 10000, 25000, 50000, 100000, 500000};

    stats->wait_ns += waited;
    if (waited > stats->wait_max_ns)
        stats->wait_max_ns = waited;
    if (kind) {
        stats->batch_calls++;
        stats->batch_ns += elapsed;
        if (elapsed > stats->batch_max_ns)
            stats->batch_max_ns = elapsed;
    } else {
        stats->single_calls++;
        stats->single_ns += elapsed;
        if (elapsed > stats->single_max_ns)
            stats->single_max_ns = elapsed;
    }
    for (bucket = 0; bucket < 7 && elapsed >= limits[bucket]; bucket++)
        ;
    stats->histogram[kind][bucket]++;
}
#endif
