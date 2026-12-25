#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <errno.h>
#include "frost_read_protocol.h"

#define FROST_MAGIC1 0xF4057ACEUL
#define FROST_MAGIC2 0x0DEFACEDUL

#define FROST_OPEN 1

#define FROST_MAX_POINTS 16
#define FROST_NREGS 33
#define FROST_NQREGS 32
#define FROST_OP_NONE  0u
#define FROST_OP_READ  1u
#define FROST_OP_WRITE 2u

#define MASK_SET(m, i, v) do { \
	int _b = (i) >> 2, _o = ((i) & 3) << 1; \
	(m)[_b] = ((m)[_b] & ~(3u << _o)) | (((v) & 3u) << _o); \
} while (0)

struct frost_rw {
	uint64_t addr;
	uint64_t size;
	uint64_t buf;
};

struct frost_wp {
	uint64_t addr;
	uint32_t len;
	uint32_t type;
};

struct frost_hit {
	uint64_t count;
	uint64_t pc;
	uint64_t regs[31];
};

struct frost_mp_point {
	uint32_t idx;
	uint32_t _pad;
	uint64_t addr;
	uint32_t len;
	uint32_t type;
	uint8_t  mask[9];
	uint8_t  _pad2[7];
	uint64_t wvals[FROST_NREGS];
	uint8_t  qmask[8];
	uint8_t  _pad3[8];
	uint64_t qwvals[FROST_NQREGS * 2];
};

struct frost_mp_hit {
	uint32_t idx;
	uint32_t _pad;
	uint64_t count;
	uint64_t pc;
	uint64_t pstate;
	uint64_t regs[FROST_NREGS];
	uint64_t qregs[FROST_NQREGS * 2];
	uint32_t fpsr;
	uint32_t fpcr;
};

struct frost_caps {
	uint32_t version;
	uint32_t wrps;
	uint32_t brps;
	uint32_t max_points;
	uint32_t hwbp_ok;
	uint32_t hidden;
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

static volatile uint64_t watched_a;
static volatile uint64_t watched_b;
static volatile uint64_t watched_wb;

static int in_proc_modules(void)
{
	FILE *f = fopen("/proc/modules", "r");
	if (!f) return -1;
	char line[512];
	int found = 0;
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, "frost")) { found = 1; break; }
	}
	fclose(f);
	return found;
}

static int in_sysfs(void)
{
	struct stat st;
	return stat("/sys/module/frost", &st) == 0;
}

static int t_hide(void)
{
	int p = in_proc_modules();
	int s = in_sysfs();
	printf("[hide] /proc/modules: %s   /sys/module/frost: %s\n",
	       p ? "VISIBLE" : "hidden",
	       s ? "VISIBLE" : "hidden");
	return (!p && !s) ? 0 : 1;
}

static int t_caps(int fd)
{
	struct frost_caps c;
	memset(&c, 0, sizeof(c));
	if (ioctl(fd, FROST_IOC_CAPS, &c) != 0) {
		perror("[caps] ioctl");
		return 1;
	}
	printf("[caps] ver=%u wrps=%u brps=%u max_pts=%u hwbp=%u hidden=%u\n",
	       c.version, c.wrps, c.brps, c.max_points, c.hwbp_ok, c.hidden);
	return c.version == 32 ? 0 : 1;
}

static int t_legacy(int fd)
{
	int pid = getpid();
	if (ioctl(fd, FROST_IOC_ATTACH, &pid) != 0) {
		perror("[legacy] attach");
		return 1;
	}

	struct frost_wp wp;
	wp.addr = (uint64_t)&watched_a;
	wp.len = 8;
	wp.type = 2;
	if (ioctl(fd, FROST_IOC_SET_WP, &wp) != 0) {
		perror("[legacy] set_wp");
		return 1;
	}

	watched_a = 0x11111111;
	usleep(2000);

	struct frost_hit h;
	if (ioctl(fd, FROST_IOC_GET_HIT, &h) != 0) {
		perror("[legacy] get_hit");
		return 1;
	}
	printf("[legacy] hits=%lu pc=0x%lx %s\n",
	       (unsigned long)h.count, (unsigned long)h.pc,
	       h.count > 0 ? "OK" : "FAIL");
	ioctl(fd, FROST_IOC_CLEAR_WP, 0);
	return h.count > 0 ? 0 : 1;
}

static int t_multi(int fd)
{
	struct frost_mp_point pt;

	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);

	memset(&pt, 0, sizeof(pt));
	pt.idx = 0;
	pt.addr = (uint64_t)&watched_a;
	pt.len = 8;
	pt.type = 2;
	MASK_SET(pt.mask, 0, FROST_OP_READ);
	if (ioctl(fd, FROST_IOC_MP_SET, &pt) != 0) {
		perror("[multi] set pt0");
		return 1;
	}

	memset(&pt, 0, sizeof(pt));
	pt.idx = 1;
	pt.addr = (uint64_t)&watched_b;
	pt.len = 8;
	pt.type = 2;
	MASK_SET(pt.mask, 0, FROST_OP_READ);
	if (ioctl(fd, FROST_IOC_MP_SET, &pt) != 0) {
		perror("[multi] set pt1");
		return 1;
	}

	watched_a = 0x22222222;
	usleep(2000);
	watched_b = 0x33333333;
	usleep(2000);

	struct frost_mp_hit h0, h1;
	memset(&h0, 0, sizeof(h0)); h0.idx = 0;
	memset(&h1, 0, sizeof(h1)); h1.idx = 1;

	if (ioctl(fd, FROST_IOC_MP_HIT, &h0) != 0) {
		perror("[multi] hit pt0");
		return 1;
	}
	if (ioctl(fd, FROST_IOC_MP_HIT, &h1) != 0) {
		perror("[multi] hit pt1");
		return 1;
	}

	printf("[multi] pt0 hits=%lu pc=0x%lx x0=0x%lx\n",
	       (unsigned long)h0.count, (unsigned long)h0.pc,
	       (unsigned long)h0.regs[0]);
	printf("[multi] pt1 hits=%lu pc=0x%lx x0=0x%lx\n",
	       (unsigned long)h1.count, (unsigned long)h1.pc,
	       (unsigned long)h1.regs[0]);

	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);
	return (h0.count > 0 && h1.count > 0) ? 0 : 1;
}

static int t_writeback(int fd)
{
	struct frost_mp_point pt;
	uint64_t x0_after = 0;

	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);
	watched_wb = 0;

	memset(&pt, 0, sizeof(pt));
	pt.idx = 0;
	pt.addr = (uint64_t)&watched_wb;
	pt.len = 8;
	pt.type = 2;
	MASK_SET(pt.mask, 0, FROST_OP_WRITE);
	pt.wvals[0] = 0xDEADBEEFCAFEBABEULL;

	if (ioctl(fd, FROST_IOC_MP_SET, &pt) != 0) {
		perror("[wb] set");
		return 1;
	}

#if defined(__aarch64__)
	asm volatile(
		"mov x0, #0x1111\n"
		"str x0, [%1]\n"
		"mov %0, x0\n"
		: "=r"(x0_after)
		: "r"(&watched_wb)
		: "x0", "memory"
	);
#else
	watched_wb = 0x1111;
	x0_after = 0x1111;
#endif
	usleep(2000);

	struct frost_mp_hit h;
	memset(&h, 0, sizeof(h));
	h.idx = 0;
	ioctl(fd, FROST_IOC_MP_HIT, &h);

	printf("[wb] hits=%lu  watched_wb=0x%lx  x0_after=0x%lx (want 0xdeadbeefcafebabe)\n",
	       (unsigned long)h.count,
	       (unsigned long)watched_wb,
	       (unsigned long)x0_after);

	int ok = (x0_after == 0xDEADBEEFCAFEBABEULL);
	printf("[wb] result: %s\n", ok ? "OK" : "FAIL");

	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);
	return ok ? 0 : 1;
}

#if defined(__aarch64__)
extern void target_fn(void);
asm(".text\n"
    ".p2align 2\n"
    ".global target_fn\n"
    ".type target_fn, %function\n"
    "target_fn:\n"
    "nop\n"
    "ret\n"
    ".size target_fn, .-target_fn\n");
extern uint64_t range_target(uint64_t value);
extern void range_load_site(void);
extern int compare_target(uint32_t bits);
extern void speed_compare_site(void);
asm(".text\n"
    ".p2align 2\n"
    ".global range_target\n"
    ".type range_target, %function\n"
    "range_target:\n"
    "sub sp, sp, #0x30\n"
    "str x0, [sp, #0x20]\n"
    ".global range_load_site\n"
    "range_load_site:\n"
    "ldr x8, [sp, #0x20]\n"
    "mov x0, x8\n"
    "add sp, sp, #0x30\n"
    "ret\n"
    ".size range_target, .-range_target\n"
    ".p2align 2\n"
    ".global compare_target\n"
    ".type compare_target, %function\n"
    "compare_target:\n"
    "fmov s2, w0\n"
    ".global speed_compare_site\n"
    "speed_compare_site:\n"
    "fcmp s2, #0.0\n"
    "cset w0, gt\n"
    "ret\n"
    ".size compare_target, .-compare_target\n");
#else
static void target_fn(void) __attribute__((noinline));
static void target_fn(void)
{
	asm volatile("nop");
}
#endif

static int t_exec(int fd)
{
	struct frost_mp_point pt;

	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);

	memset(&pt, 0, sizeof(pt));
	pt.idx = 0;
	pt.addr = (uint64_t)&target_fn;
	pt.len = 4;
	pt.type = 4;
	MASK_SET(pt.mask, 0, FROST_OP_READ);
	MASK_SET(pt.mask, 30, FROST_OP_READ);

	if (ioctl(fd, FROST_IOC_MP_SET, &pt) != 0) {
		perror("[exec] set");
		return 1;
	}

	for (int i = 0; i < 256; i++)
		target_fn();

	struct frost_mp_hit h;
	memset(&h, 0, sizeof(h));
	h.idx = 0;
	ioctl(fd, FROST_IOC_MP_HIT, &h);

	printf("[exec] hits=%lu pc=0x%lx target=0x%lx lr=0x%lx\n",
	       (unsigned long)h.count, (unsigned long)h.pc,
	       (unsigned long)&target_fn, (unsigned long)h.regs[30]);

	int ok = (h.count == 256);
	printf("[exec] result: %s\n", ok ? "OK" : "FAIL");

	if (ok) {
		MASK_SET(pt.mask, 9, FROST_OP_WRITE);
		pt.wvals[9] = 0x1920;
		if (ioctl(fd, FROST_IOC_MP_SET, &pt) != 0) {
			perror("[update] set");
			ok = 0;
		} else {
			memset(&h, 0, sizeof(h));
			h.idx = 0;
			if (ioctl(fd, FROST_IOC_MP_HIT, &h) != 0 || h.count != 256)
				ok = 0;
			for (int i = 0; i < 64; i++)
				target_fn();
			if (ioctl(fd, FROST_IOC_MP_HIT, &h) != 0 || h.count != 320)
				ok = 0;
			printf("[update] hits=%lu want=320 result=%s\n",
			       (unsigned long)h.count, ok ? "OK" : "FAIL");
		}
	}

	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);
	return ok ? 0 : 1;
}

static int t_instruction_paths(int fd)
{
#if defined(__aarch64__)
	const uint32_t samples[] = {0x3f800000, 0xbf800000, 0, 0x7fc00000};
	int failed = 0;

	for (int mode = 0; mode < 2; mode++) {
		struct frost_mp_point point;
		struct frost_mp_hit hit;
		int results_ok = 1;

		ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);
		memset(&point, 0, sizeof(point));
		point.addr = mode == 0 ? (uint64_t)&range_load_site :
					(uint64_t)&speed_compare_site;
		point.type = 4;
		point.len = 4;
		if (ioctl(fd, FROST_IOC_MP_SET, &point) != 0) {
			perror("[instruction] set");
			return 1;
		}
		for (unsigned int i = 0; i < 256; i++) {
			if (mode == 0) {
				uint64_t value = 0x1234567800000000ULL + i;

				if (range_target(value) != value)
					results_ok = 0;
			} else if (compare_target(samples[i & 3]) != ((i & 3) == 0)) {
				results_ok = 0;
			}
		}
		memset(&hit, 0, sizeof(hit));
		if (ioctl(fd, FROST_IOC_MP_HIT, &hit) != 0 || hit.count != 256)
			results_ok = 0;
		printf("[%s] hits=%lu want=256 result=%s\n",
		       mode == 0 ? "range-load" : "speed-compare",
		       (unsigned long)hit.count, results_ok ? "OK" : "FAIL");
		failed += !results_ok;
	}
	ioctl(fd, FROST_IOC_MP_CLR_ALL, 0);
	return failed;
#else
	(void)fd;
	return 0;
#endif
}

static int t_reads(int fd)
{
	unsigned char source[128], output[128];
	struct frost_rw request = {(uint64_t)(uintptr_t)source, 64,
				  (uint64_t)(uintptr_t)output};
	struct frost_read_stats stats;
	struct frost_read_config config;
	struct frost_read_entry entries[4];
	struct frost_read_batch batch;
	unsigned char destination[4][64];
	long page_size = sysconf(_SC_PAGESIZE);
	unsigned char *mapping;
	int ok = 1;

	for (int i = 0; i < 128; i++) source[i] = (unsigned char)(i + 7);
	for (unsigned int reuse = 0; reuse < 2; reuse++) {
		config.reuse = reuse;
		config.flags = FROST_READ_RESET_STATS;
		if (ioctl(fd, FROST_IOC_READ_CONFIG, &config) != 0) return 1;
		for (int i = 0; i < 2; i++) {
			if (ioctl(fd, FROST_IOC_READ, &request) != 64 ||
			    memcmp(source, output, 64) != 0) ok = 0;
		}
		if (ioctl(fd, FROST_IOC_READ_STATS, &stats) != 0) return 1;
		if (stats.single_calls != 2 || stats.items != 2 || stats.copied_bytes != 128 ||
		    stats.full_items != 2 || stats.failed_items ||
		    stats.allocations != (reuse ? 1 : 2) || stats.reuses != (reuse ? 1 : 0))
			ok = 0;
	}
	if (page_size <= 0) return 1;
	mapping = mmap(NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mapping == MAP_FAILED) return 1;
	memset(mapping, 0x6b, page_size);
	if (mprotect(mapping + page_size, page_size, PROT_NONE) != 0) {
		munmap(mapping, (size_t)page_size * 2);
		return 1;
	}
	config.reuse = 1;
	config.flags = FROST_READ_RESET_STATS;
	if (ioctl(fd, FROST_IOC_READ_CONFIG, &config) != 0) ok = 0;
	memset(entries, 0, sizeof(entries));
	memset(destination, 0xa5, sizeof(destination));
	for (int i = 0; i < 4; i++) {
		entries[i].addr = (uint64_t)(uintptr_t)source;
		entries[i].size = 64;
		entries[i].buf = (uint64_t)(uintptr_t)destination[i];
	}
	entries[1].addr = 0;
	entries[2].size = 0;
	entries[3].addr = (uint64_t)(uintptr_t)(mapping + page_size - 8);
	entries[3].size = 16;
	batch.entries = (uint64_t)(uintptr_t)entries;
	batch.count = 4;
	batch.flags = 0;
	if (ioctl(fd, FROST_IOC_READ_BATCH, &batch) != 0 ||
	    entries[0].result != 64 || entries[1].result != 0 ||
	    entries[2].result != -EINVAL || entries[3].result != 8 ||
	    memcmp(source, destination[0], 64) != 0) ok = 0;
	for (int i = 0; i < 8; i++) if (destination[3][i] != 0x6b) ok = 0;
	for (int i = 8; i < 16; i++) if (destination[3][i] != 0xa5) ok = 0;
	if (ioctl(fd, FROST_IOC_READ_STATS, &stats) != 0 || stats.batch_calls != 1 ||
	    stats.items != 4 || stats.full_items != 1 || stats.partial_items != 1 ||
	    stats.failed_items != 2 || stats.copied_bytes != 72) ok = 0;
	batch.count = FROST_BATCH_LIMIT + 1;
	errno = 0;
	if (ioctl(fd, FROST_IOC_READ_BATCH, &batch) != -1 || errno != EINVAL) ok = 0;
	munmap(mapping, (size_t)page_size * 2);
	printf("[reads] legacy/reuse/batch/partial/limits: %s\n", ok ? "OK" : "FAIL");
	return ok ? 0 : 1;
}

int main(void)
{
	int fail = 0;

	printf("=== v0.32 test ===\n\n");

	fail += t_hide();

	long fd = syscall(__NR_reboot, FROST_MAGIC1, FROST_MAGIC2, FROST_OPEN, 0);
	if (fd < 0) {
		printf("open channel FAILED: %ld\n", fd);
		return 1;
	}
	printf("[open] fd=%ld\n", fd);

	fail += t_caps((int)fd);
	fail += t_legacy((int)fd);
	fail += t_multi((int)fd);
	fail += t_writeback((int)fd);
	fail += t_exec((int)fd);
	fail += t_instruction_paths((int)fd);
	fail += t_reads((int)fd);

	close((int)fd);

	printf("\n=== %s ===\n", fail == 0 ? "ALL PASS" : "SOME FAILED");
	return fail;
}
