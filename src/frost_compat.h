#ifndef FROST_COMPAT_H
#define FROST_COMPAT_H

#include <linux/version.h>

#ifndef fallthrough
#define fallthrough __attribute__((__fallthrough__))
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 12, 0)
static inline void *frost_kvmalloc(size_t size, gfp_t flags)
{
	void *memory = kmalloc(size, flags);

	if (!memory)
		memory = vmalloc(size);
	return memory;
}

static inline void frost_kvfree(const void *memory)
{
	if (is_vmalloc_addr(memory))
		vfree(memory);
	else
		kfree(memory);
}

#define kvmalloc frost_kvmalloc
#define kvfree frost_kvfree
#endif

#endif
