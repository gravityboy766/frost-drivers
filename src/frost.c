#undef CONFIG_ARM64_LSE_ATOMICS
#undef CONFIG_HARDENED_USERCOPY
#include <linux/module.h>
#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/anon_inodes.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <asm/unistd.h>

#ifndef __nocfi
#define __nocfi
#endif
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/workqueue.h>
#include <linux/percpu.h>
#include <linux/kobject.h>
#include <linux/sched.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#endif
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/ktime.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/task_work.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <asm/barrier.h>
#include <linux/jump_label.h>
#include <asm/irqflags.h>
#include "frost_compat.h"

typedef struct { int lock; } frost_lock_t;

static inline void frost_lock_init(frost_lock_t *l)
{
	l->lock = 0;
}

static inline void frost_raw_lock(frost_lock_t *l)
{
	int tmp;

	__asm__ __volatile__(
	"1:\tldaxr\t%w0, %1\n"
	"\tcbnz\t%w0, 1b\n"
	"\tstxr\t%w0, %w2, %1\n"
	"\tcbnz\t%w0, 1b\n"
	: "=&r"(tmp), "+Q"(l->lock) : "r"(1) : "memory");
}

static inline void frost_raw_unlock(frost_lock_t *l)
{
	__asm__ __volatile__("stlr\twzr, %0" : "=Q"(l->lock) :: "memory");
}

#define frost_lock_irqsave(l, flags) \
	do { (flags) = arch_local_irq_save(); frost_raw_lock(l); } while (0)
#define frost_unlock_irqrestore(l, flags) \
	do { frost_raw_unlock(l); arch_local_irq_restore(flags); } while (0)
#include "frost_emulate.h"
#include "frost_vector.h"
#include "frost_read_protocol.h"

#ifdef CONFIG_ARM64_PSEUDO_NMI
DEFINE_STATIC_KEY_FALSE(gic_nonsecure_priorities);
#endif

#define FROST_MAGIC1 0xF4057ACEUL
#define FROST_MAGIC2 0x0DEFACEDUL

#define FROST_OPEN 1
#define FROST_UNLOAD 2
#define FROST_PING 3
#define FROST_PROBE 7
#define FROST_PROBE_TOKEN 0x4654

#define FROST_ACK1 0xF4051CE0u
#define FROST_ACK2 0x0DEC0DEDu
#define FROST_TWA_RESUME 1

#define FROST_VERSION 32
#define FROST_MAX_READ (64 * 1024)

#define FROST_MAX_POINTS 16
#define FROST_NREGS 33
#define FROST_NQREGS 32

#define FROST_OP_NONE  0u
#define FROST_OP_READ  1u
#define FROST_OP_WRITE 2u

#define FROST_SCOPE_MAIN  0u
#define FROST_SCOPE_OTHER 1u
#define FROST_SCOPE_ALL   2u

#define FROST_MAX_THREADS 512

#define MASK_GET(m, i) (((m)[(i) >> 2] >> (((i) & 3) << 1)) & 3)

struct frost_rw {
	__u64 addr;
	__u64 size;
	__u64 buf;
};

struct frost_wp {
	__u64 addr;
	__u32 len;
	__u32 type;
};

struct frost_hit {
	__u64 count;
	__u64 pc;
	__u64 regs[31];
};

struct frost_mp_point {
	__u32 idx;
	__u32 scope;
	__u64 addr;
	__u32 len;
	__u32 type;
	__u8  mask[9];
	__u8  _pad2[7];
	__u64 wvals[FROST_NREGS];
	__u8  qmask[8];
	__u8  _pad3[8];
	__u64 qwvals[FROST_NQREGS * 2];
};

struct frost_mp_hit {
	__u32 idx;
	__u32 _pad;
	__u64 count;
	__u64 pc;
	__u64 pstate;
	__u64 regs[FROST_NREGS];
	__u64 qregs[FROST_NQREGS * 2];
	__u32 fpsr;
	__u32 fpcr;
};

struct frost_caps {
	__u32 version;
	__u32 wrps;
	__u32 brps;
	__u32 max_points;
	__u32 hwbp_ok;
	__u32 hidden;
};

#define FROST_IOC_PING       _IOR('F', 1, unsigned long)
#define FROST_IOC_VER        _IOR('F', 2, unsigned long)
#define FROST_IOC_ATTACH     _IOW('F', 3, int)
#define FROST_IOC_READ       _IOWR('F', 4, struct frost_rw)
#define FROST_IOC_SET_WP     _IOW('F', 5, struct frost_wp)
#define FROST_IOC_GET_HIT    _IOR('F', 6, struct frost_hit)
#define FROST_IOC_CLEAR_WP   _IO('F', 7)
#define FROST_IOC_MP_SET     _IOW('F', 10, struct frost_mp_point)
#define FROST_IOC_MP_HIT     _IOWR('F', 11, struct frost_mp_hit)
#define FROST_IOC_MP_CLR     _IOW('F', 12, int)
#define FROST_IOC_MP_CLR_ALL _IO('F', 13)
#define FROST_IOC_CAPS       _IOR('F', 14, struct frost_caps)

typedef unsigned long (*kln_t)(const char *name);
typedef struct perf_event *(*reghbp_t)(struct perf_event_attr *attr,
				       perf_overflow_handler_t triggered,
				       void *context,
				       struct task_struct *tsk);
typedef void (*unreghbp_t)(struct perf_event *bp);
typedef void (*disablehbp_t)(struct perf_event *bp);

static reghbp_t p_reg_hbp;
static unreghbp_t p_unreg_hbp;
static disablehbp_t p_disable_hbp_local;
static struct mutex *p_mod_mutex;
static int g_wrps = 4;
static int g_brps = 6;
static bool g_hidden;
static bool g_kp_on;
static atomic_t g_unloading = ATOMIC_INIT(0);
static atomic_t g_open_count = ATOMIC_INIT(0);
static int g_hide = 1;
#define FROST_DBG 0
#if FROST_DBG
#define FDBG(...) printk(KERN_ERR "FROSTDBG " __VA_ARGS__)
#else
#define FDBG(...) do {} while (0)
#endif

static inline bool frost_magic_ok(u32 m1, u32 m2)
{
	return m1 == (u32)FROST_MAGIC1 && m2 == (u32)FROST_MAGIC2;
}

static unsigned long g_kln_addr;
module_param_named(kln_addr, g_kln_addr, ulong, 0);
static inline kln_t frost_get_kln(void)
{
	if ((g_kln_addr & 0xffff000000000000UL) != 0xffff000000000000UL)
		return NULL;
	return (kln_t)g_kln_addr;
}

module_param_named(hide, g_hide, int, 0);
static bool g_rkp;
static int g_probe;
module_param_named(probe, g_probe, int, 0);
static struct work_struct g_unload_work;
static struct kprobe frost_kp;
static unsigned long g_current_kprobe;
static bool g_legacy_syscall_args;
static void **g_sct;
static void *g_orig_reboot;
static bool g_sct_on;
static bool g_use_ptregs;
typedef long (*frost_kread_t)(void *dst, const void *src, size_t size);
static frost_kread_t p_kernel_read;
static void frost_sct_unhook(void);

static unsigned long g_cred_off;
static unsigned long g_glead_off;
static bool g_task_layout_ok;

static u32 frost_cur_euid(void)
{
	unsigned long t, c;

	if (!g_cred_off)
		return 0;
	t = (unsigned long)current;
	c = *(unsigned long *)(t + g_cred_off);
	if ((c & 0xffff000000000000UL) != 0xffff000000000000UL)
		return 0;
	return *(u32 *)(c + 0x14);
}

static bool frost_authorized_caller(void)
{
	unsigned long t, c;

	if (!g_cred_off)
		return true;
	t = (unsigned long)current;
	c = *(unsigned long *)(t + g_cred_off);
	if ((c & 0xffff000000000000UL) != 0xffff000000000000UL)
		return true;
	return *(u32 *)(c + 0x14) == 0;
}

typedef long (*frost_user_read_t)(void *dst, const void __user *src, size_t size);
static frost_user_read_t p_user_read_nofault;

typedef void (*frost_unregkp_t)(struct kprobe *p);
static frost_unregkp_t p_unregister_kprobe;

typedef int (*frost_regkp_t)(struct kprobe *p);
static frost_regkp_t p_register_kprobe;

static int frost_cfu(void *dst, const void __user *src, unsigned long n)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
	if (!access_ok(VERIFY_READ, src, n))
		return -EFAULT;
	return copy_from_user(dst, src, n) ? -EFAULT : 0;
#else
	if (!access_ok(src, n))
		return -EFAULT;
	return raw_copy_from_user(dst, src, n) ? -EFAULT : 0;
#endif
}

static int frost_ctu(void __user *dst, const void *src, unsigned long n)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
	if (!access_ok(VERIFY_WRITE, dst, n))
		return -EFAULT;
	return copy_to_user(dst, src, n) ? -EFAULT : 0;
#else
	if (!access_ok(dst, n))
		return -EFAULT;
	return raw_copy_to_user(dst, src, n) ? -EFAULT : 0;
#endif
}

typedef int (*frost_apv_t)(struct task_struct *tsk, unsigned long addr,
			   void *buf, int len, unsigned int gup_flags);
static frost_apv_t p_access_process_vm;

static int __nocfi frost_w_access_process_vm(struct task_struct *task,
					     unsigned long address,
					     void *buffer, int size,
					     unsigned int flags)
{
	if (!p_access_process_vm)
		return -ENOSYS;
	return p_access_process_vm(task, address, buffer, size, flags);
}

typedef int (*frost_twa_t)(struct task_struct *task,
			   struct callback_head *work, int notify);
static frost_twa_t p_task_work_add;

static void __nocfi frost_w_unreg_kprobe(struct kprobe *kp)
{
	if (p_unregister_kprobe)
		p_unregister_kprobe(kp);
}

static int __nocfi frost_w_reg_kprobe(struct kprobe *kp)
{
	if (p_register_kprobe)
		return p_register_kprobe(kp);
	return -ENOSYS;
}

static void __nocfi frost_w_unreg_hbp(struct perf_event *bp)
{
	if (p_unreg_hbp)
		p_unreg_hbp(bp);
}

static void __nocfi frost_w_disable_hbp_local(struct perf_event *bp)
{
	if (p_disable_hbp_local)
		p_disable_hbp_local(bp);
}

struct frost_hs {
	u32 magic1;
	u32 magic2;
	u32 cmd;
	u32 version;
	s64 result;
	u32 hwbp;
	u32 brp;
	u32 wrp;
	u32 max_points;
};

struct frost_open_tw {
	struct callback_head cb;
	unsigned long uptr;
	unsigned long cmd;
};

static void frost_unload_work(struct work_struct *w)
{
	if (g_kp_on) {
		frost_w_unreg_kprobe(&frost_kp);
		g_kp_on = false;
	}
	if (g_sct_on)
		frost_sct_unhook();
}

static inline int frost_cas32(int *ptr, int old, int newv)
{
	int prev, status;

	__asm__ __volatile__(
	"1:	ldxr	%w0, %2\n"
	"	cmp	%w0, %w3\n"
	"	b.ne	2f\n"
	"	stlxr	%w1, %w4, %2\n"
	"	cbnz	%w1, 1b\n"
	"2:	dmb	ish\n"
	: "=&r" (prev), "=&r" (status), "+Q" (*ptr)
	: "r" (old), "r" (newv)
	: "cc", "memory");
	return prev;
}

static long frost_do_unload(void)
{
	if (!frost_authorized_caller())
		return -EACCES;
	if (g_hidden)
		return -EOPNOTSUPP;
	if (frost_cas32(&g_unloading.counter, 0, 1) != 0)
		return 0;
	smp_mb__after_atomic();
	if (atomic_read(&g_open_count) > 0) {
		atomic_set(&g_unloading, 0);
		return -EBUSY;
	}
	schedule_work(&g_unload_work);
	return 0;
}

struct frost_mp_slot {
	struct perf_event **bps;
	int nbps;
	int idx;
	__u64 addr;
	bool  is_exec;
	u32 scope;
	int bp_type;
	int bp_len;



	__u8  mask[9];
	__u8  qmask[8];
	__u64 wvals[FROST_NREGS];
	__u64 qwvals[FROST_NQREGS * 2] __aligned(16);
	__u64 hit_count;
	__u64 hit_pc;
	__u64 hit_pstate;
	__u64 hit_regs[FROST_NREGS];
	__u64 hit_qregs[FROST_NQREGS * 2] __aligned(16);
	__u32 hit_fpsr;
	__u32 hit_fpcr;
	frost_lock_t lock;
};

static void __nocfi frost_mp_unregister_slot(struct frost_mp_slot *s);

struct frost_ctx {
	u32 owner_euid;
	void *read_buffer;
	size_t read_capacity;
	bool read_reuse;
	bool read_timing;
	u64 read_started_ns;
	struct frost_read_stats read_stats;
	struct frost_read_entry read_entries[FROST_BATCH_LIMIT];
	struct mutex ioctl_lock;
	struct task_struct *task;
	struct perf_event *bp;
	frost_lock_t lock;
	struct frost_hit hit;
	struct frost_mp_slot *mp[FROST_MAX_POINTS];
};

static void frost_wp_handler(struct perf_event *bp,
			     struct perf_sample_data *data,
			     struct pt_regs *regs)
{
	struct frost_ctx *ctx = bp->overflow_handler_context;
	unsigned long flags;
	int i;

	if (!ctx)
		return;

	frost_lock_irqsave(&ctx->lock, flags);
	ctx->hit.count++;
	ctx->hit.pc = regs->pc;
	for (i = 0; i < 31; i++)
		ctx->hit.regs[i] = regs->regs[i];
	frost_unlock_irqrestore(&ctx->lock, flags);

	frost_w_disable_hbp_local(bp);
}

static inline __u64 frost_read_reg(struct pt_regs *regs, int i)
{
	if (i < 31)
		return regs->regs[i];
	if (i == 31)
		return regs->sp;
	if (i == 32)
		return regs->pc;
	return 0;
}

static inline void frost_write_reg(struct pt_regs *regs, int i, __u64 v)
{
	if (i < 31)
		regs->regs[i] = v;
	else if (i == 31)
		regs->sp = v;
	else if (i == 32)
		regs->pc = v;
}

static inline void frost_store_q(__u64 *p)
{
	asm volatile(
		".arch_extension fp\n\t"
		".arch_extension simd\n\t"
		"str q0,  [%0, #0x000]\n\t"
		"str q1,  [%0, #0x010]\n\t"
		"str q2,  [%0, #0x020]\n\t"
		"str q3,  [%0, #0x030]\n\t"
		"str q4,  [%0, #0x040]\n\t"
		"str q5,  [%0, #0x050]\n\t"
		"str q6,  [%0, #0x060]\n\t"
		"str q7,  [%0, #0x070]\n\t"
		"str q8,  [%0, #0x080]\n\t"
		"str q9,  [%0, #0x090]\n\t"
		"str q10, [%0, #0x0a0]\n\t"
		"str q11, [%0, #0x0b0]\n\t"
		"str q12, [%0, #0x0c0]\n\t"
		"str q13, [%0, #0x0d0]\n\t"
		"str q14, [%0, #0x0e0]\n\t"
		"str q15, [%0, #0x0f0]\n\t"
		"str q16, [%0, #0x100]\n\t"
		"str q17, [%0, #0x110]\n\t"
		"str q18, [%0, #0x120]\n\t"
		"str q19, [%0, #0x130]\n\t"
		"str q20, [%0, #0x140]\n\t"
		"str q21, [%0, #0x150]\n\t"
		"str q22, [%0, #0x160]\n\t"
		"str q23, [%0, #0x170]\n\t"
		"str q24, [%0, #0x180]\n\t"
		"str q25, [%0, #0x190]\n\t"
		"str q26, [%0, #0x1a0]\n\t"
		"str q27, [%0, #0x1b0]\n\t"
		"str q28, [%0, #0x1c0]\n\t"
		"str q29, [%0, #0x1d0]\n\t"
		"str q30, [%0, #0x1e0]\n\t"
		"str q31, [%0, #0x1f0]\n\t"
		".arch_extension nosimd\n\t"
		".arch_extension nofp\n\t"
		:
		: "r"(p)
		: "memory");
}

static inline void frost_load_q(const __u64 *p)
{
	asm volatile(
		".arch_extension fp\n\t"
		".arch_extension simd\n\t"
		"ldr q0,  [%0, #0x000]\n\t"
		"ldr q1,  [%0, #0x010]\n\t"
		"ldr q2,  [%0, #0x020]\n\t"
		"ldr q3,  [%0, #0x030]\n\t"
		"ldr q4,  [%0, #0x040]\n\t"
		"ldr q5,  [%0, #0x050]\n\t"
		"ldr q6,  [%0, #0x060]\n\t"
		"ldr q7,  [%0, #0x070]\n\t"
		"ldr q8,  [%0, #0x080]\n\t"
		"ldr q9,  [%0, #0x090]\n\t"
		"ldr q10, [%0, #0x0a0]\n\t"
		"ldr q11, [%0, #0x0b0]\n\t"
		"ldr q12, [%0, #0x0c0]\n\t"
		"ldr q13, [%0, #0x0d0]\n\t"
		"ldr q14, [%0, #0x0e0]\n\t"
		"ldr q15, [%0, #0x0f0]\n\t"
		"ldr q16, [%0, #0x100]\n\t"
		"ldr q17, [%0, #0x110]\n\t"
		"ldr q18, [%0, #0x120]\n\t"
		"ldr q19, [%0, #0x130]\n\t"
		"ldr q20, [%0, #0x140]\n\t"
		"ldr q21, [%0, #0x150]\n\t"
		"ldr q22, [%0, #0x160]\n\t"
		"ldr q23, [%0, #0x170]\n\t"
		"ldr q24, [%0, #0x180]\n\t"
		"ldr q25, [%0, #0x190]\n\t"
		"ldr q26, [%0, #0x1a0]\n\t"
		"ldr q27, [%0, #0x1b0]\n\t"
		"ldr q28, [%0, #0x1c0]\n\t"
		"ldr q29, [%0, #0x1d0]\n\t"
		"ldr q30, [%0, #0x1e0]\n\t"
		"ldr q31, [%0, #0x1f0]\n\t"
		".arch_extension nosimd\n\t"
		".arch_extension nofp\n\t"
		:
		: "r"(p)
		: "memory");
}

static inline __u32 frost_read_fpsr(void)
{
	__u64 v;

	asm volatile(".arch_extension fp\n\t"
		     "mrs %0, fpsr\n\t"
		     ".arch_extension nofp\n\t"
		     : "=r"(v));
	return (__u32)v;
}

static inline __u32 frost_read_fpcr(void)
{
	__u64 v;

	asm volatile(".arch_extension fp\n\t"
		     "mrs %0, fpcr\n\t"
		     ".arch_extension nofp\n\t"
		     : "=r"(v));
	return (__u32)v;
}

static bool __nocfi frost_complete_instruction(struct frost_mp_slot *s,
				       struct pt_regs *regs)
{
	struct frost_arm64_state state;
	u32 instruction = 0;

	int i;

	if (regs->pc != s->addr)
		return true;
	if (!p_user_read_nofault) {

		goto fallback;
	}
	if (p_user_read_nofault(&instruction,
				 (const void __user *)(unsigned long)regs->pc,
				 sizeof(instruction))) {

		goto fallback;
	}
	if ((instruction & 0xffc0f400U) == 0x4f809000U) {
		u64 q[FROST_NQREGS * 2] __aligned(16);

		if (frost_read_fpcr() & 0x9f00U) {

			goto fallback;
		}
		frost_store_q(q);
		if (frost_emulate_vector(instruction, q)) {
			frost_load_q(q);
			regs->pc += 4;

			return true;
		}
		goto fallback;
	}
	if ((instruction & 0xfffffc1fU) == 0x1e202008U) {
		u64 q[FROST_NQREGS * 2] __aligned(16);
		u64 flags;

		if (frost_read_fpcr() & 0x9f00U) {

			goto fallback;
		}
		frost_store_q(q);
		if (frost_emulate_compare_zero(instruction, q, &flags)) {
			frost_load_q(q);
			regs->pstate = (regs->pstate & ~0xf0000000ULL) | flags;
			regs->pc += 4;

			return true;
		}
		goto fallback;
	}
	if ((instruction & 0xffc00000U) == 0xf9400000U) {
		u64 value;
		unsigned int rn = (instruction >> 5) & 31;
		unsigned int rt = instruction & 31;
		u64 address = rn == 31 ? regs->sp : regs->regs[rn];

		address += ((instruction >> 10) & 0xfff) * 8ULL;
		if (p_user_read_nofault(&value,
				       (const void __user *)(unsigned long)address,
				       sizeof(value))) {

			goto fallback;
		}
		if (rt < 31)
			regs->regs[rt] = value;
		regs->pc += 4;

		return true;
	}
	if ((instruction & 0xffc00000U) == 0xbd400000U) {
		u64 q[FROST_NQREGS * 2] __aligned(16);
		u32 scalar;
		unsigned int rn = (instruction >> 5) & 31;
		unsigned int rt = instruction & 31;
		u64 address = rn == 31 ? regs->sp : regs->regs[rn];

		address += ((instruction >> 10) & 0xfff) * 4ULL;
		if (p_user_read_nofault(&scalar,
				       (const void __user *)(unsigned long)address,
				       sizeof(scalar))) {

			goto fallback;
		}
		frost_store_q(q);
		q[rt * 2] = scalar;
		q[rt * 2 + 1] = 0;
		frost_load_q(q);
		regs->pc += 4;

		return true;
	}
	for (i = 0; i < 31; i++)
		state.x[i] = regs->regs[i];
	state.sp = regs->sp;
	state.pc = regs->pc;
	state.pstate = regs->pstate;
	if (!frost_emulate_arm64(instruction, &state))
		goto fallback;
	for (i = 0; i < 31; i++)
		regs->regs[i] = state.x[i];
	regs->sp = state.sp;
	regs->pc = state.pc;
	regs->pstate = state.pstate;

	return true;

fallback:

	return false;
}

static void frost_mp_handler(struct perf_event *bp,
			     struct perf_sample_data *data,
			     struct pt_regs *regs)
{
	struct frost_mp_slot *s = bp->overflow_handler_context;
	unsigned long flags;
	int i;
	__u8 op;
	bool want_qread = false;
	bool want_qwrite = false;
	bool completed = false;

	if (!s)
		return;
	if (s->is_exec && regs->pc != s->addr)
		return;

	frost_lock_irqsave(&s->lock, flags);

	s->hit_count++;
	s->hit_pc = regs->pc;
	s->hit_pstate = regs->pstate;

	for (i = 0; i < FROST_NREGS; i++) {
		op = MASK_GET(s->mask, i);
		if (op & FROST_OP_READ)
			s->hit_regs[i] = frost_read_reg(regs, i);
	}

	for (i = 0; i < FROST_NQREGS; i++) {
		op = MASK_GET(s->qmask, i);
		if (op & FROST_OP_READ)
			want_qread = true;
		if (op & FROST_OP_WRITE)
			want_qwrite = true;
	}

	if (want_qread) {
		frost_store_q(s->hit_qregs);
		s->hit_fpsr = frost_read_fpsr();
		s->hit_fpcr = frost_read_fpcr();
	}

	for (i = 0; i < FROST_NREGS; i++) {
		op = MASK_GET(s->mask, i);
		if (op & FROST_OP_WRITE)
			frost_write_reg(regs, i, s->wvals[i]);
	}

	if (want_qwrite) {
		__u64 qb[FROST_NQREGS * 2] __aligned(16);

		frost_store_q(qb);
		for (i = 0; i < FROST_NQREGS; i++) {
			op = MASK_GET(s->qmask, i);
			if (op & FROST_OP_WRITE) {
				qb[i * 2] = s->qwvals[i * 2];
				qb[i * 2 + 1] = s->qwvals[i * 2 + 1];
			}
		}
		frost_load_q(qb);
	}

	if (s->is_exec)
		completed = frost_complete_instruction(s, regs);
	frost_unlock_irqrestore(&s->lock, flags);

	if (s->is_exec) {
		if (!completed)
			frost_w_disable_hbp_local(bp);
	} else {
		frost_w_disable_hbp_local(bp);
	}
}

static int frost_release(struct inode *inode, struct file *file)
{
	struct frost_ctx *ctx = file->private_data;
	int i;

	if (ctx) {
		if (ctx->bp)
			frost_w_unreg_hbp(ctx->bp);
		for (i = 0; i < FROST_MAX_POINTS; i++) {
			if (ctx->mp[i]) {
				frost_mp_unregister_slot(ctx->mp[i]);
				kfree(ctx->mp[i]);
				ctx->mp[i] = NULL;
			}
		}
		if (ctx->task)
			put_task_struct(ctx->task);
		kvfree(ctx->read_buffer);
		kfree(ctx);
		atomic_dec(&g_open_count);
	}
	module_put(THIS_MODULE);
	return 0;
}

static long __nocfi frost_do_attach(struct frost_ctx *ctx, unsigned long arg)
{
	struct pid *p;
	struct task_struct *t, *old;
	int pid, i;

	if (frost_cfu(&pid, (void __user *)arg, sizeof(pid)))
		return -EFAULT;

	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!t)
		return -ESRCH;

	old = ctx->task;
	if (old != t) {
		if (ctx->bp && p_unreg_hbp) {
			p_unreg_hbp(ctx->bp);
			ctx->bp = NULL;
		}
		for (i = 0; i < FROST_MAX_POINTS; i++) {
			if (ctx->mp[i]) {
				frost_mp_unregister_slot(ctx->mp[i]);
				kfree(ctx->mp[i]);
				ctx->mp[i] = NULL;
			}
		}
	}
	ctx->task = t;
	if (old)
		put_task_struct(old);
	return 0;
}

#include "frost_read_core.h"

static long __nocfi frost_do_set_wp(struct frost_ctx *ctx, unsigned long arg)
{
	struct frost_wp wp;
	struct perf_event_attr attr;
	struct perf_event *bp;
	unsigned long flags;
	int blen, btype = 0;

	if (!p_reg_hbp)
		return -ENOSYS;
	if (!ctx->task)
		return -ENODEV;
	if (frost_cfu(&wp, (void __user *)arg, sizeof(wp)))
		return -EFAULT;

	switch (wp.len) {
	case 1: blen = HW_BREAKPOINT_LEN_1; break;
	case 2: blen = HW_BREAKPOINT_LEN_2; break;
	case 4: blen = HW_BREAKPOINT_LEN_4; break;
	case 8: blen = HW_BREAKPOINT_LEN_8; break;
	default: return -EINVAL;
	}
	if (wp.type & 1)
		btype |= HW_BREAKPOINT_R;
	if (wp.type & 2)
		btype |= HW_BREAKPOINT_W;
	if (!btype)
		return -EINVAL;

	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_BREAKPOINT;
	attr.size = sizeof(attr);
	attr.bp_addr = wp.addr;
	attr.bp_len = blen;
	attr.bp_type = btype;
	attr.sample_period = 1;

	if (ctx->bp) {
		p_unreg_hbp(ctx->bp);
		ctx->bp = NULL;
	}

	frost_lock_irqsave(&ctx->lock, flags);
	memset(&ctx->hit, 0, sizeof(ctx->hit));
	frost_unlock_irqrestore(&ctx->lock, flags);

	bp = p_reg_hbp(&attr, frost_wp_handler, ctx, ctx->task);
	if (IS_ERR(bp))
		return PTR_ERR(bp);

	ctx->bp = bp;
	return 0;
}

static long frost_do_get_hit(struct frost_ctx *ctx, unsigned long arg)
{
	struct frost_hit h;
	unsigned long flags;

	frost_lock_irqsave(&ctx->lock, flags);
	h = ctx->hit;
	frost_unlock_irqrestore(&ctx->lock, flags);

	if (frost_ctu((void __user *)arg, &h, sizeof(h)))
		return -EFAULT;
	return 0;
}

static int frost_type_to_bptype(__u32 type, int *btype_out)
{
	switch (type) {
	case 1: *btype_out = HW_BREAKPOINT_R; return 0;
	case 2: *btype_out = HW_BREAKPOINT_W; return 0;
	case 3: *btype_out = HW_BREAKPOINT_R | HW_BREAKPOINT_W; return 0;
	case 4: *btype_out = HW_BREAKPOINT_X; return 0;
	default: return -EINVAL;
	}
}

static int frost_len_to_bplen(__u32 len, int btype, int *blen_out)
{
	if (btype == HW_BREAKPOINT_X) {
		*blen_out = HW_BREAKPOINT_LEN_4;
		return 0;
	}
	switch (len) {
	case 1: *blen_out = HW_BREAKPOINT_LEN_1; return 0;
	case 2: *blen_out = HW_BREAKPOINT_LEN_2; return 0;
	case 4: *blen_out = HW_BREAKPOINT_LEN_4; return 0;
	case 8: *blen_out = HW_BREAKPOINT_LEN_8; return 0;
	default: return -EINVAL;
	}
}

static void __nocfi frost_mp_unregister_slot(struct frost_mp_slot *s)
{
	int i;

	if (s->bps) {
		for (i = 0; i < s->nbps; i++) {
			if (s->bps[i] && p_unreg_hbp)
				p_unreg_hbp(s->bps[i]);
		}

		kfree(s->bps);
		s->bps = NULL;
		s->nbps = 0;
	}
}

static long __nocfi frost_do_mp_set(struct frost_ctx *ctx, unsigned long arg)
{
	struct frost_mp_point pt;
	struct frost_mp_slot *s;
	struct perf_event_attr attr;
	struct perf_event *bp;
	struct task_struct **tasks;
	struct task_struct *leader, *t;
	unsigned long flags;
	int blen, btype, r, ntasks, i;
	bool too_many = false;

	if (!p_reg_hbp)
		return -ENOSYS;
	if (!ctx->task)
		return -ENODEV;
	if (frost_cfu(&pt, (void __user *)arg, sizeof(pt)))
		return -EFAULT;
	if (pt.idx >= FROST_MAX_POINTS || !pt.addr ||
	    (pt.scope & 0xff) > FROST_SCOPE_ALL ||
	    (pt.type == 4 && (pt.addr & 3)))
		return -EINVAL;

	r = frost_type_to_bptype(pt.type, &btype);
	if (r)
		return r;
	r = frost_len_to_bplen(pt.len, btype, &blen);
	if (r)
		return r;

	if (!ctx->mp[pt.idx]) {
		ctx->mp[pt.idx] = kzalloc(sizeof(*s), GFP_KERNEL);
		if (!ctx->mp[pt.idx])
			return -ENOMEM;
		frost_lock_init(&ctx->mp[pt.idx]->lock);
		ctx->mp[pt.idx]->idx = pt.idx;
	}
	s = ctx->mp[pt.idx];

	if (s->bps && s->nbps > 0 && s->addr == pt.addr &&
	    s->scope == (pt.scope & 0xff) && s->bp_type == btype &&
	    s->bp_len == blen) {
		frost_lock_irqsave(&s->lock, flags);
		memcpy(s->mask, pt.mask, sizeof(s->mask));
		memcpy(s->qmask, pt.qmask, sizeof(s->qmask));
		memcpy(s->wvals, pt.wvals, sizeof(s->wvals));
		memcpy(s->qwvals, pt.qwvals, sizeof(s->qwvals));
		frost_unlock_irqrestore(&s->lock, flags);
		return 0;
	}

	frost_mp_unregister_slot(s);

	frost_lock_irqsave(&s->lock, flags);
	s->addr = pt.addr;
	s->scope = pt.scope & 0xff;
	s->bp_type = btype;
	s->bp_len = blen;
	s->is_exec = (btype == HW_BREAKPOINT_X);



	memcpy(s->mask, pt.mask, sizeof(s->mask));
	memcpy(s->qmask, pt.qmask, sizeof(s->qmask));
	memcpy(s->wvals, pt.wvals, sizeof(s->wvals));
	memcpy(s->qwvals, pt.qwvals, sizeof(s->qwvals));
	s->hit_count = 0;
	s->hit_pc = 0;
	s->hit_pstate = 0;
	memset(s->hit_regs, 0, sizeof(s->hit_regs));
	memset(s->hit_qregs, 0, sizeof(s->hit_qregs));
	s->hit_fpsr = 0;
	s->hit_fpcr = 0;
	frost_unlock_irqrestore(&s->lock, flags);

	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_BREAKPOINT;
	attr.size = sizeof(attr);
	attr.bp_addr = pt.addr;
	attr.bp_len = blen;
	attr.bp_type = btype;
	attr.sample_period = 1;

	tasks = kmalloc_array(FROST_MAX_THREADS, sizeof(*tasks), GFP_KERNEL);
	if (!tasks) {
		kfree(s);
		ctx->mp[pt.idx] = NULL;
		return -ENOMEM;
	}

	ntasks = 0;
	if ((pt.scope & 0xFF) == FROST_SCOPE_MAIN) {
		get_task_struct(ctx->task);
		tasks[ntasks++] = ctx->task;
	} else if (!g_task_layout_ok) {
		get_task_struct(ctx->task);
		tasks[ntasks++] = ctx->task;
	} else {
		leader = ctx->task->group_leader;
		if ((pt.scope & 0xff) == FROST_SCOPE_ALL) {
			get_task_struct(leader);
			tasks[ntasks++] = leader;
		}
		rcu_read_lock();
		for_each_thread(leader, t) {
			if (ntasks >= FROST_MAX_THREADS) {
				too_many = true;
				break;
			}
			get_task_struct(t);
			tasks[ntasks++] = t;
		}
		rcu_read_unlock();
	}
	if (too_many) {
		for (i = 0; i < ntasks; i++)
			put_task_struct(tasks[i]);
		kfree(tasks);
		kfree(s);
		ctx->mp[pt.idx] = NULL;
		return -E2BIG;
	}
	if (!ntasks) {
		kfree(tasks);
		kfree(s);
		ctx->mp[pt.idx] = NULL;
		return -ESRCH;
	}

	s->bps = kcalloc(ntasks, sizeof(*s->bps), GFP_KERNEL);
	if (!s->bps) {
		for (i = 0; i < ntasks; i++)
			put_task_struct(tasks[i]);
		kfree(tasks);
		kfree(s);
		ctx->mp[pt.idx] = NULL;
		return -ENOMEM;
	}

	s->nbps = 0;
	r = 0;
	for (i = 0; i < ntasks; i++) {
		bp = p_reg_hbp(&attr, frost_mp_handler, s, tasks[i]);
		put_task_struct(tasks[i]);
		if (IS_ERR(bp)) {
			r = PTR_ERR(bp);
			i++;
			break;
		}
		s->bps[s->nbps++] = bp;
	}
	for (; i < ntasks; i++)
		put_task_struct(tasks[i]);
	kfree(tasks);

	if (r || s->nbps != ntasks) {
		if (!r)
			r = -EINVAL;
		frost_mp_unregister_slot(s);
		kfree(s);
		ctx->mp[pt.idx] = NULL;
		return r;
	}

	return 0;
}

static long frost_do_mp_hit(struct frost_ctx *ctx, unsigned long arg)
{
	struct frost_mp_hit h;
	struct frost_mp_slot *s;
	unsigned long flags;

	if (frost_cfu(&h, (void __user *)arg, sizeof(h)))
		return -EFAULT;
	if (h.idx >= FROST_MAX_POINTS)
		return -EINVAL;
	s = ctx->mp[h.idx];
	if (!s)
		return -ENOENT;

	frost_lock_irqsave(&s->lock, flags);
	h.count = s->hit_count;
	h.pc = s->hit_pc;
	h.pstate = s->hit_pstate;
	memcpy(h.regs, s->hit_regs, sizeof(h.regs));
	memcpy(h.qregs, s->hit_qregs, sizeof(h.qregs));
	h.fpsr = s->hit_fpsr;
	h.fpcr = s->hit_fpcr;
	frost_unlock_irqrestore(&s->lock, flags);

	if (frost_ctu((void __user *)arg, &h, sizeof(h)))
		return -EFAULT;
	return 0;
}

static long frost_do_mp_clr(struct frost_ctx *ctx, unsigned long arg)
{
	int idx;

	if (frost_cfu(&idx, (void __user *)arg, sizeof(idx)))
		return -EFAULT;
	if (idx < 0 || idx >= FROST_MAX_POINTS)
		return -EINVAL;

	if (ctx->mp[idx]) {
		frost_mp_unregister_slot(ctx->mp[idx]);
		kfree(ctx->mp[idx]);
		ctx->mp[idx] = NULL;
	}
	return 0;
}

static long frost_do_mp_clr_all(struct frost_ctx *ctx)
{
	int i;

	for (i = 0; i < FROST_MAX_POINTS; i++) {
		if (ctx->mp[i]) {
			frost_mp_unregister_slot(ctx->mp[i]);
			kfree(ctx->mp[i]);
			ctx->mp[i] = NULL;
		}
	}
	return 0;
}

static long frost_do_caps(unsigned long arg)
{
	struct frost_caps c;

	memset(&c, 0, sizeof(c));
	c.version = FROST_VERSION;
	c.wrps = g_wrps;
	c.brps = g_brps;
	c.max_points = FROST_MAX_POINTS;
	c.hwbp_ok = (p_reg_hbp && p_access_process_vm) ? 1 : 0;
	c.hidden = g_hidden ? 1 : 0;

	if (frost_ctu((void __user *)arg, &c, sizeof(c)))
		return -EFAULT;
	return 0;
}

static long __nocfi frost_ioctl_dispatch(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct frost_ctx *ctx = file->private_data;
	unsigned long val;

	switch (cmd) {
	case FROST_IOC_PING:
		val = 0xF40557ACUL;
		if (frost_ctu((void __user *)arg, &val, sizeof(val)))
			return -EFAULT;
		return 0;
	case FROST_IOC_VER:
		val = FROST_VERSION;
		if (frost_ctu((void __user *)arg, &val, sizeof(val)))
			return -EFAULT;
		return 0;
	case FROST_IOC_ATTACH:
		return frost_do_attach(ctx, arg);
	case FROST_IOC_READ:
		return frost_do_read(ctx, arg);
	case FROST_IOC_READ_BATCH:
		return frost_do_read_batch(ctx, arg);
	case FROST_IOC_READ_STATS:
		return frost_do_read_stats(ctx, arg);
	case FROST_IOC_READ_CONFIG:
		return frost_do_read_config(ctx, arg);
	case FROST_IOC_SET_WP:
		return frost_do_set_wp(ctx, arg);
	case FROST_IOC_GET_HIT:
		return frost_do_get_hit(ctx, arg);
	case FROST_IOC_CLEAR_WP:
		if (ctx->bp) {
			p_unreg_hbp(ctx->bp);
			ctx->bp = NULL;
		}
		return 0;
	case FROST_IOC_MP_SET:
		return frost_do_mp_set(ctx, arg);
	case FROST_IOC_MP_HIT:
		return frost_do_mp_hit(ctx, arg);
	case FROST_IOC_MP_CLR:
		return frost_do_mp_clr(ctx, arg);
	case FROST_IOC_MP_CLR_ALL:
		return frost_do_mp_clr_all(ctx);
	case FROST_IOC_CAPS:
		return frost_do_caps(arg);
	default:
		return -ENOTTY;
	}
}

static long frost_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct frost_ctx *ctx = file->private_data;
	bool measured = cmd == FROST_IOC_READ || cmd == FROST_IOC_READ_BATCH;
	u64 started = (measured && ctx && ctx->read_timing) ? ktime_get_ns() : 0;
	u64 acquired = 0;
	long result;

	if (!ctx || !frost_authorized_caller() ||
	    frost_cur_euid() != ctx->owner_euid)
		return -EACCES;
	if (atomic_read(&g_unloading))
		return -ESHUTDOWN;

	result = mutex_lock_interruptible(&ctx->ioctl_lock);
	if (result)
		return result;
	if (started)
		acquired = ktime_get_ns();
	result = frost_ioctl_dispatch(file, cmd, arg);
	if (started)
		frost_finish_read(ctx, cmd, started, acquired);
	mutex_unlock(&ctx->ioctl_lock);
	return result;
}

static const struct file_operations frost_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = frost_ioctl,
	.compat_ioctl = frost_ioctl,
	.release = frost_release,
};

static long frost_open_fd(void)
{
	int fd;
	struct file *f;
	struct frost_ctx *ctx;

	if (!frost_authorized_caller())
		return -EACCES;
	if (atomic_read(&g_unloading))
		return -ESHUTDOWN;
	atomic_inc(&g_open_count);
	smp_mb__after_atomic();
	if (atomic_read(&g_unloading)) {
		atomic_dec(&g_open_count);
		return -ESHUTDOWN;
	}
	if (!try_module_get(THIS_MODULE))
		goto fail_count;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx) {
		module_put(THIS_MODULE);
		atomic_dec(&g_open_count);
		return -ENOMEM;
	}
	frost_lock_init(&ctx->lock);
	mutex_init(&ctx->ioctl_lock);
	ctx->owner_euid = frost_cur_euid();
	ctx->read_reuse = true;
	ctx->read_timing = false;
	frost_reset_read_stats(ctx);

	fd = get_unused_fd_flags(O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		kfree(ctx);
		module_put(THIS_MODULE);
		atomic_dec(&g_open_count);
		return fd;
	}

	f = anon_inode_getfile("[eventpoll]", &frost_fops, ctx, O_RDWR);
	if (IS_ERR(f)) {
		put_unused_fd(fd);
		kfree(ctx);
		module_put(THIS_MODULE);
		atomic_dec(&g_open_count);
		return PTR_ERR(f);
	}

	fd_install(fd, f);
	return fd;

fail_count:
	atomic_dec(&g_open_count);
	return -ENODEV;
}

static long frost_syscall(struct pt_regs *u)
{
	unsigned long cmd = u->regs[2];

	if (!frost_authorized_caller())
		return -EACCES;
	switch (cmd) {
	case FROST_OPEN:
		return frost_open_fd();
	case FROST_UNLOAD:
		return frost_do_unload();
	default:
		return -EINVAL;
	}
}

static long frost_syscall_legacy(unsigned long magic1, unsigned long magic2,
				 unsigned long cmd, unsigned long uptr)
{
	(void)magic1;
	(void)magic2;
	(void)uptr;
	if (!frost_authorized_caller())
		return -EACCES;
	switch (cmd) {
	case FROST_OPEN:
		return frost_open_fd();
	case FROST_UNLOAD:
		return frost_do_unload();
	default:
		return -EINVAL;
	}
}

static int frost_user_put(unsigned long uptr, const void *src, size_t n)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
	if (!access_ok(VERIFY_WRITE, (void __user *)uptr, n))
		return -EFAULT;
	return copy_to_user((void __user *)uptr, src, n) ? -EFAULT : 0;
#else
	int r;

	if (!access_ok((void __user *)uptr, n))
		return -EFAULT;
	pagefault_disable();
	r = raw_copy_to_user((void __user *)uptr, src, n) ? -EFAULT : 0;
	pagefault_enable();
	return r;
#endif
}

static void frost_fill_hs(struct frost_hs *hs)
{
	memset(hs, 0, sizeof(*hs));
	hs->magic1 = FROST_ACK1;
	hs->magic2 = FROST_ACK2;
	hs->version = FROST_VERSION;
	hs->hwbp = (p_reg_hbp && p_access_process_vm) ? 1 : 0;
	hs->brp = g_brps;
	hs->wrp = g_wrps;
	hs->max_points = FROST_MAX_POINTS;
}

static void frost_open_cb(struct callback_head *cb)
{
	struct frost_open_tw *tw = container_of(cb, struct frost_open_tw, cb);
	struct frost_hs hs;

	frost_fill_hs(&hs);
	switch (tw->cmd) {
	case FROST_PING:
		hs.result = 0;
		break;
	case FROST_OPEN:
		hs.result = frost_open_fd();
		break;
	case FROST_UNLOAD:
		hs.result = frost_do_unload();
		break;
	default:
		hs.result = -EINVAL;
		break;
	}
	(void)frost_user_put(tw->uptr, &hs, sizeof(hs));
	kfree(tw);
}

#define FROST_NODE_BASE 0x46520000u

static char g_node_name[24];
module_param_string(node, g_node_name, sizeof(g_node_name), 0);
static bool g_node_on;

static long frost_node_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct frost_hs hs;
	unsigned int c;

	(void)file;
	if ((cmd & 0xffff0000u) != FROST_NODE_BASE)
		return -EINVAL;
	if (!frost_authorized_caller())
		return -EACCES;
	c = cmd & 0xffffu;
	frost_fill_hs(&hs);
	switch (c) {
	case FROST_PING:
		hs.result = 0;
		break;
	case FROST_OPEN:
		hs.result = frost_open_fd();
		break;
	case FROST_UNLOAD:
		hs.result = frost_do_unload();
		break;
	default:
		return -EINVAL;
	}
	if (copy_to_user((void __user *)arg, &hs, sizeof(hs)))
		return -EFAULT;
	return 0;
}

static const struct file_operations frost_node_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = frost_node_ioctl,
	.compat_ioctl = frost_node_ioctl,
};

static struct miscdevice frost_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.fops = &frost_node_fops,
	.mode = 0600,
};

static bool __nocfi frost_queue_channel(unsigned long cmd, unsigned long uptr)
{
	struct frost_open_tw *tw;

	if (!current)
		return false;
	if (!frost_authorized_caller() || atomic_read(&g_unloading))
		return false;
	if (!p_task_work_add)
		return false;
	tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return false;
	tw->cb.next = NULL;
	tw->cb.func = frost_open_cb;
	tw->uptr = uptr;
	tw->cmd = cmd;
	if (p_task_work_add(current, &tw->cb, FROST_TWA_RESUME)) {
		kfree(tw);
		return false;
	}
	return true;
}

static inline void frost_clear_cur_kprobe(void)
{
	struct kprobe **slot;

	if (!g_current_kprobe) {
		FDBG("clear: curkp base unresolved\n");
		return;
	}
	slot = (struct kprobe **)((char *)g_current_kprobe + __my_cpu_offset);
	FDBG("clear: slot=%lx val=%lx frostkp=%lx\n", (unsigned long)slot,
	     (unsigned long)*slot, (unsigned long)&frost_kp);
	if (*slot == &frost_kp)
		*slot = NULL;
}

static int frost_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *u;
	u32 m1, m2;
	unsigned long cmd, uptr;

	if (atomic_read(&g_unloading))
		return 0;
	u = g_legacy_syscall_args ? regs : (struct pt_regs *)regs->regs[0];
	if (!u)
		return 0;
	m1 = (u32)u->regs[0];
	m2 = (u32)u->regs[1];

	if (!frost_magic_ok(m1, m2))
		return 0;

	cmd = u->regs[2];
	uptr = u->regs[3];
	FDBG("pre fired cmd=%lx uptr=%lx legacy=%d\n", cmd, uptr,
	     g_legacy_syscall_args);

	if (cmd == FROST_PROBE) {
		regs->regs[0] = FROST_PROBE_TOKEN;
		instruction_pointer_set(regs, regs->regs[30]);
		frost_clear_cur_kprobe();
		return 1;
	}
	if (uptr) {
		frost_queue_channel(cmd, uptr);
		return 0;
	}
	instruction_pointer_set(regs, g_legacy_syscall_args ?
				(unsigned long)frost_syscall_legacy :
				(unsigned long)frost_syscall);
	frost_clear_cur_kprobe();
	return 1;
}
NOKPROBE_SYMBOL(frost_pre);
NOKPROBE_SYMBOL(frost_user_put);
NOKPROBE_SYMBOL(frost_fill_hs);
NOKPROBE_SYMBOL(frost_queue_channel);
NOKPROBE_SYMBOL(frost_syscall);
NOKPROBE_SYMBOL(frost_syscall_legacy);

static struct kprobe frost_kp = {
	.symbol_name = "__arm64_sys_reboot",
	.pre_handler = frost_pre,
};

static int frost_register_channel(void)
{
	static const char * const names[] = {
		"__arm64_sys_reboot",
		"SyS_reboot",
		"sys_reboot",
	};
	int i, result = -ENOENT;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		frost_kp.symbol_name = names[i];
		g_legacy_syscall_args = i != 0;
		result = frost_w_reg_kprobe(&frost_kp);
		if (!result)
			return 0;
	}
	return result;
}

static void frost_read_caps(void)
{
	u64 dfr0;

	asm volatile("mrs %0, id_aa64dfr0_el1" : "=r"(dfr0));
	g_wrps = ((dfr0 >> 20) & 0xf) + 1;
	g_brps = ((dfr0 >> 12) & 0xf) + 1;
	if (g_wrps < 1 || g_wrps > 16)
		g_wrps = 4;
	if (g_brps < 1 || g_brps > 16)
		g_brps = 6;
}

static void __nocfi frost_resolve(void)
{
	kln_t kln = frost_get_kln();

	if (!kln)
		return;

	p_unregister_kprobe = (frost_unregkp_t)kln("unregister_kprobe");
	p_register_kprobe = (frost_regkp_t)kln("register_kprobe");
	g_current_kprobe = kln("current_kprobe");
	{
		unsigned long it = kln("init_task");
		unsigned long ic = kln("init_cred");

		if (it && ic &&
		    (it & 0xffff000000000000UL) == 0xffff000000000000UL &&
		    (ic & 0xffff000000000000UL) == 0xffff000000000000UL) {
			unsigned long off;

			for (off = 0x100; off < 0x1800; off += 8)
				if (*(unsigned long *)(it + off) == ic &&
				    *(unsigned long *)(it + off + 8) == ic) {
					g_cred_off = off;
					break;
				}
		}
		if (it && (it & 0xffff000000000000UL) == 0xffff000000000000UL) {
			unsigned long off;

			for (off = 0x100; off < 0x1800; off += 8) {
				const unsigned long *p = (const unsigned long *)(it + off);

				if (p[0] == it && p[1] == it &&
				    p[2] == it + off + 16 &&
				    p[4] == it + off + 32 &&
				    p[6] == it) {
					g_glead_off = off + 48;
					break;
				}
			}
		}
		g_task_layout_ok =
			g_glead_off == offsetof(struct task_struct, group_leader) &&
			g_cred_off == offsetof(struct task_struct, cred);
	}

	g_rkp = kln("uh_call") || kln("rkp_init") || kln("rkp_deferred_init") ||
		kln("uh_init") || kln("rkp_cred_enable");

	p_reg_hbp = (reghbp_t)kln("register_user_hw_breakpoint");
	p_unreg_hbp = (unreghbp_t)kln("unregister_hw_breakpoint");
	p_disable_hbp_local = (disablehbp_t)kln("perf_event_disable_local");
	if (!p_reg_hbp || !p_unreg_hbp || !p_disable_hbp_local) {
		p_reg_hbp = NULL;
		p_unreg_hbp = NULL;
		p_disable_hbp_local = NULL;
	}

	p_user_read_nofault = (frost_user_read_t)kln("copy_from_user_nofault");
	if (!p_user_read_nofault)
		p_user_read_nofault = (frost_user_read_t)kln("probe_user_read");

	p_access_process_vm = (frost_apv_t)kln("access_process_vm");

	p_task_work_add = (frost_twa_t)kln("task_work_add");

	p_mod_mutex = (struct mutex *)kln("module_mutex");

	p_kernel_read = (frost_kread_t)kln("copy_from_kernel_nofault");
	if (!p_kernel_read)
		p_kernel_read = (frost_kread_t)kln("probe_kernel_read");
}

static void frost_hide_self(void)
{
	if (g_hidden)
		return;

	{
		struct list_head *l = &THIS_MODULE->list;

		if (((unsigned long)l->next & 0xffff000000000000UL) != 0xffff000000000000UL ||
		    ((unsigned long)l->prev & 0xffff000000000000UL) != 0xffff000000000000UL ||
		    l->next->prev != l || l->prev->next != l)
			return;
	}

	if (p_mod_mutex)
		mutex_lock(p_mod_mutex);
	list_del_init(&THIS_MODULE->list);
	if (p_mod_mutex)
		mutex_unlock(p_mod_mutex);

	kobject_del(&THIS_MODULE->mkobj.kobj);

	g_hidden = true;
}

static int frost_write_slot(void **slot, void *val)
{
	unsigned long va = (unsigned long)slot;
	unsigned long off = va & (PAGE_SIZE - 1);
	phys_addr_t pa = virt_to_phys((void *)(va & PAGE_MASK));
	unsigned long pfn = pa >> PAGE_SHIFT;
	struct page *pg;
	void *tmp;

	if (!pfn_valid(pfn))
		return -1;
	pg = pfn_to_page(pfn);
	tmp = vmap(&pg, 1, VM_MAP, PAGE_KERNEL);
	if (!tmp)
		return -1;
	if (*(void **)((char *)tmp + off) != *slot) {
		vunmap(tmp);
		return -1;
	}
	*(void **)((char *)tmp + off) = val;
	vunmap(tmp);
	return 0;
}

static void ** __nocfi frost_find_sct(kln_t kln)
{
	unsigned long a_read, a_close, a_openat, a_dup;
	unsigned long c_read = 0, c_close = 0, c_openat = 0, c_dup = 0;
	unsigned long lo, hi, addr, v, iter = 0;

	if (!kln || !p_kernel_read)
		return NULL;
	a_read = kln("__arm64_sys_read");
	if (a_read) {
		g_use_ptregs = true;
		a_close = kln("__arm64_sys_close");
		a_openat = kln("__arm64_sys_openat");
		a_dup = kln("__arm64_sys_dup");
		c_read = kln("__arm64_sys_read.cfi_jt");
		c_close = kln("__arm64_sys_close.cfi_jt");
		c_openat = kln("__arm64_sys_openat.cfi_jt");
		c_dup = kln("__arm64_sys_dup.cfi_jt");
		if (!c_read)
			c_read = kln("__arm64_sys_read.cfi");
		if (!c_close)
			c_close = kln("__arm64_sys_close.cfi");
		if (!c_openat)
			c_openat = kln("__arm64_sys_openat.cfi");
		if (!c_dup)
			c_dup = kln("__arm64_sys_dup.cfi");
	} else {
		g_use_ptregs = false;
		a_read = kln("sys_read");
		a_close = kln("sys_close");
		a_openat = kln("sys_openat");
		a_dup = kln("sys_dup");
		c_read = kln("sys_read.cfi");
		c_close = kln("sys_close.cfi");
		c_openat = kln("sys_openat.cfi");
		c_dup = kln("sys_dup.cfi");
	}
	if (!a_read || !a_close || !a_openat || !a_dup) {
		FDBG("sct: anchors rd=%lx cl=%lx op=%lx dp=%lx\n",
		     a_read, a_close, a_openat, a_dup);
		return NULL;
	}
	FDBG("sct: anchors ok cfi rd=%lx cl=%lx\n", c_read, c_close);

	v = kln("sys_call_table");
	FDBG("sct: symbol=%lx stext=%lx end=%lx\n", v, kln("_stext"), kln("_end"));
	if (v && !p_kernel_read((void *)&addr, (void *)(v + __NR_close * sizeof(void *)), sizeof(addr)) &&
	    (addr == a_close || (c_close && addr == c_close)))
		return (void **)v;

	lo = kln("_stext");
	if (!lo)
		lo = kln("_text");
	hi = kln("_end");
	if (!hi)
		hi = kln("_etext");
	if (!lo || !hi || hi <= lo || hi - lo > (256UL << 20))
		return NULL;

	if (v && v >= lo && v < hi) {
		unsigned long e[4];
		int ok = 1, i;

		if (p_kernel_read((void *)&e[0], (void *)(v + __NR_close * sizeof(void *)), sizeof(e[0])) ||
		    p_kernel_read((void *)&e[1], (void *)(v + __NR_read * sizeof(void *)), sizeof(e[1])) ||
		    p_kernel_read((void *)&e[2], (void *)(v + __NR_openat * sizeof(void *)), sizeof(e[2])) ||
		    p_kernel_read((void *)&e[3], (void *)(v + __NR_dup * sizeof(void *)), sizeof(e[3])))
			ok = 0;
		for (i = 0; ok && i < 4; i++)
			if (e[i] < lo || e[i] >= hi)
				ok = 0;
		if (ok && (e[0] == e[1] || e[0] == e[2] || e[0] == e[3] || e[1] == e[2]))
			ok = 0;
		if (ok) {
			FDBG("sct: accepted via symbol cl=%lx rd=%lx\n", e[0], e[1]);
			return (void **)v;
		}
		FDBG("sct: symbol entries rejected cl=%lx rd=%lx\n", e[0], e[1]);
	}

	for (addr = lo; addr + (__NR_dup + 1) * sizeof(void *) <= hi;
	     addr += sizeof(void *)) {
		if ((++iter & 0xffff) == 0)
			cond_resched();
		if (p_kernel_read((void *)&v, (void *)(addr + __NR_close * sizeof(void *)), sizeof(v)) ||
		    (v != a_close && !(c_close && v == c_close)))
			continue;
		if (p_kernel_read((void *)&v, (void *)(addr + __NR_read * sizeof(void *)), sizeof(v)) ||
		    (v != a_read && !(c_read && v == c_read)))
			continue;
		if (p_kernel_read((void *)&v, (void *)(addr + __NR_openat * sizeof(void *)), sizeof(v)) ||
		    (v != a_openat && !(c_openat && v == c_openat)))
			continue;
		if (p_kernel_read((void *)&v, (void *)(addr + __NR_dup * sizeof(void *)), sizeof(v)) ||
		    (v != a_dup && !(c_dup && v == c_dup)))
			continue;
		return (void **)addr;
	}
	return NULL;
}

static long __nocfi frost_sct_reboot_pt(const struct pt_regs *regs)
{
	u32 m1 = (u32)regs->regs[0];
	u32 m2 = (u32)regs->regs[1];
	unsigned long cmd, uptr;

	if (frost_magic_ok(m1, m2) &&
	    frost_authorized_caller() && !atomic_read(&g_unloading)) {
		cmd = regs->regs[2];
		uptr = regs->regs[3];
		if (uptr) {
			frost_queue_channel(cmd, uptr);
			return 0;
		}
		if (cmd == FROST_PROBE)
			return FROST_PROBE_TOKEN;
		return frost_syscall((struct pt_regs *)regs);
	}
	return ((long (*)(const struct pt_regs *))g_orig_reboot)(regs);
}

static long __nocfi frost_sct_reboot_legacy(long magic1, long magic2,
					    long cmd, long uptr)
{
	if (frost_magic_ok((u32)magic1, (u32)magic2) &&
	    frost_authorized_caller() && !atomic_read(&g_unloading)) {
		if (uptr) {
			frost_queue_channel((unsigned long)cmd, (unsigned long)uptr);
			return 0;
		}
		if (cmd == FROST_PROBE)
			return FROST_PROBE_TOKEN;
		return frost_syscall_legacy((unsigned long)magic1, (unsigned long)magic2,
					    (unsigned long)cmd, (unsigned long)uptr);
	}
	return ((long (*)(long, long, long, long))g_orig_reboot)(magic1, magic2, cmd, uptr);
}

static bool frost_sct_hook(void)
{
	g_sct = frost_find_sct(frost_get_kln());
	if (!g_sct) {
		FDBG("sct: table not found kread=%d\n", !!p_kernel_read);
		return false;
	}
	g_orig_reboot = g_sct[__NR_reboot];
	if (!g_orig_reboot) {
		FDBG("sct: orig reboot null\n");
		return false;
	}
	if (frost_write_slot(&g_sct[__NR_reboot],
			     g_use_ptregs ? (void *)frost_sct_reboot_pt :
					    (void *)frost_sct_reboot_legacy)) {
		FDBG("sct: write_slot failed ptregs=%d\n", g_use_ptregs);
		return false;
	}
	if (g_sct[__NR_reboot] == g_orig_reboot) {
		FDBG("sct: slot unchanged\n");
		return false;
	}
	FDBG("sct: hooked ptregs=%d\n", g_use_ptregs);
	return true;
}

static void frost_sct_unhook(void)
{
	if (!g_sct_on || !g_sct)
		return;
	frost_write_slot(&g_sct[__NR_reboot], g_orig_reboot);
	g_sct_on = false;
}

static int __init frost_init(void)
{
	int r;

	INIT_WORK(&g_unload_work, frost_unload_work);
	frost_read_caps();
	frost_resolve();
	FDBG("resolve kln=%lx apv=%lx regkp=%lx curkp=%lx credoff=%lx\n",
	     g_kln_addr, (unsigned long)p_access_process_vm,
	     (unsigned long)p_register_kprobe, g_current_kprobe, g_cred_off);
	FDBG("resolve2 kread=%d twa=%d reghbp=%d brps=%d wrps=%d rkp=%d glead=%lx lay=%d\n",
	     !!p_kernel_read, !!p_task_work_add, !!p_reg_hbp, g_brps, g_wrps,
	     g_rkp, g_glead_off, g_task_layout_ok);
	if (g_probe) {
		FDBG("probe mode: resolve-only, no hook installed\n");
		return 0;
	}
#ifndef FROST_SAFE_MODE
	if (!p_access_process_vm)
		return -ENODEV;
	if (g_rkp) {
		FDBG("rkp detected: node channel only\n");
		if (!g_node_name[0])
			return -ENXIO;
		frost_misc.name = g_node_name;
		r = misc_register(&frost_misc);
		if (r) {
			FDBG("init refuse: rkp node_register r=%d\n", r);
			return -ENXIO;
		}
		g_node_on = true;
		FDBG("node ready\n");
	} else if (p_register_kprobe && p_unregister_kprobe && g_current_kprobe) {
		r = frost_register_channel();
		FDBG("register_channel r=%d\n", r);
		if (r) {
			if (!frost_sct_hook())
				return r;
			g_sct_on = true;
		} else {
			g_kp_on = true;
		}
	} else if (frost_sct_hook()) {
		g_sct_on = true;
	} else {
		FDBG("init refuse: curkp=%lx regkp=%d sct_failed\n",
		     g_current_kprobe, !!p_register_kprobe);
		return -ENXIO;
	}
	FDBG("init done kp=%d sct=%d node=%d hide=%d\n", g_kp_on, g_sct_on,
	     g_node_on, g_hide);
	if (g_hide && !g_node_on)
		frost_hide_self();
	else if (g_hide)
		FDBG("hide skipped on node channel\n");
	FDBG("init returning 0\n");
#else
	(void)r;
#endif
	return 0;
}

static void __exit frost_exit(void)
{
	cancel_work_sync(&g_unload_work);
	if (g_node_on) {
		misc_deregister(&frost_misc);
		g_node_on = false;
	}
	if (g_kp_on) {
		frost_w_unreg_kprobe(&frost_kp);
		g_kp_on = false;
	}
	if (g_sct_on)
		frost_sct_unhook();
}

module_init(frost_init);
module_exit(frost_exit);

MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("memory access helper");

