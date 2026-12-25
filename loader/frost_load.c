#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <elf.h>

#define FROST_MAGIC1 0xF4057ACEUL
#define FROST_MAGIC2 0x0DEFACEDUL
#define FROST_VERSION 32
#define FROST_OPEN 1
#define FROST_UNLOAD 2
#define FROST_PING 3
#define FROST_LDBG 0
#define FROST_MODNAME "mz7x"
#define FROST_NODE_BASE 0x46520000u

static char g_node_name[16];
static char g_node_path[32];


static void frost_make_node_name(void)
{
    static const char set[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    unsigned char r[10];
    int fd, i;

    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    if (read(fd, r, sizeof(r)) != (ssize_t)sizeof(r)) {
        close(fd);
        return;
    }
    close(fd);
    g_node_name[0] = set[r[0] % 26];
    for (i = 1; i < 9; i++)
        g_node_name[i] = set[r[i] % (int)(sizeof(set) - 1)];
    g_node_name[9] = 0;
    snprintf(g_node_path, sizeof(g_node_path), "/dev/%s", g_node_name);
}
#define FROST_ACK1 0xF4051CE0u
#define FROST_ACK2 0x0DEC0DEDu
struct frost_loader_caps { uint32_t version, wrps, brps, max_points, hwbp, hidden; };
struct frost_hs { uint32_t magic1, magic2, cmd, version; int64_t result; uint32_t hwbp, brp, wrp, max_points; };
struct frost_profile { char id[96], series[24], android[24], pages[24], mode[24], release[256], file[128]; };
struct frost_rw { uint64_t addr, size, buf; };

#define FROST_IOC_ATTACH _IOW('F', 3, int)
#define FROST_IOC_READ   _IOWR('F', 4, struct frost_rw)
#define FROST_IOC_CAPS   _IOR('F', 14, struct frost_loader_caps)

static int g_color = 0;
#define FROST_LB 374
#define C_RESET (g_color ? "\033[0m" : "")
#define C_RED   (g_color ? "\033[38;2;255;90;90m" : "")
#define C_GRN   (g_color ? "\033[38;2;80;220;120m" : "")
#define C_YEL   (g_color ? "\033[38;2;255;180;70m" : "")
#define C_CYN   (g_color ? "\033[38;2;90;200;255m" : "")
#define C_BLU   (g_color ? "\033[38;2;80;150;255m" : "")
#define C_MAG   (g_color ? "\033[38;2;200;120;255m" : "")
#define C_DIM   (g_color ? "\033[2m" : "")

static void grad(const char *s, int r1, int g1, int b1, int r2, int g2, int b2)
{
    size_t n = strlen(s), i;
    if (!g_color) { fputs(s, stdout); return; }
    for (i = 0; i < n; i++) {
        double t = n > 1 ? (double)i / (double)(n - 1) : 0.0;
        int r = (int)(r1 + (r2 - r1) * t);
        int g = (int)(g1 + (g2 - g1) * t);
        int b = (int)(b1 + (b2 - b1) * t);
        printf("\033[38;2;%d;%d;%dm%c", r, g, b, (unsigned char)s[i]);
    }
    fputs("\033[0m", stdout);
}

static void frost_banner(void)
{
    if (!g_color) {
        printf("\n  ========================================\n");
        printf("            F R O S T   D R I V E R\n");
        printf("        Telegram @FrostKernel  b%d\n", FROST_LB);
        printf("  ========================================\n\n");
        return;
    }
    printf("\n  ");
    grad("========================================", 56, 160, 255, 255, 140, 66);
    printf("\n  \033[38;2;120;205;255m\342\235\204\033[0m   ");
    grad("F R O S T   D R I V E R", 56, 160, 255, 255, 140, 66);
    printf("   \033[38;2;255;165;85m\342\235\204\033[0m\n");
    printf("  \033[2m       Telegram @FrostKernel \033[0m\033[38;2;110;150;200m\302\267 b%d\033[0m\n  ", FROST_LB);
    grad("========================================", 56, 160, 255, 255, 140, 66);
    printf("\n\n");
}

static void frost_ok(const char *m) { printf("%s  [+] %s%s\n", C_GRN, m, C_RESET); }
static void frost_err(const char *m) { printf("%s  [-] %s%s\n", C_RED, m, C_RESET); }
static void frost_info(const char *m) { printf("%s  [*] %s%s\n", C_CYN, m, C_RESET); }
static void frost_warn(const char *m) { printf("%s  [!] %s%s\n", C_YEL, m, C_RESET); }
static void frost_rule(void) { printf("%s  ----------------------------------------%s\n", C_DIM, C_RESET); }

static int frost_write_all(int fd, const void *buffer, size_t length);

static char g_dbg_profile[96];
static char g_dbg_release[256];

static void frost_dbg(const char *fmt, ...)
{
#if FROST_LDBG
    FILE *f;
    va_list ap;
    f = fopen("/data/local/tmp/frost_debug.log", "a");
    if (!f)
        return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fflush(f);
    fsync(fileno(f));
    fclose(f);
#else
    (void)fmt;
#endif
}

static void frost_stage_mark(const char *stage)
{
#if FROST_LDBG
    int fd = open("/data/local/tmp/frost_stage.txt", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return;
    (void)frost_write_all(fd, stage, strlen(stage));
    fsync(fd);
    close(fd);
    sync();
#else
    (void)stage;
#endif
}

static void frost_stage_done(void)
{
#if FROST_LDBG
    unlink("/data/local/tmp/frost_stage.txt");
    sync();
#else
#endif
}

#if FROST_LDBG
static void frost_show_pstore(void)
{
#if FROST_LDBG
    static const char * const paths[] = {
        "/sys/fs/pstore/console-ramoops-0",
        "/sys/fs/pstore/console-ramoops",
        "/sys/fs/pstore/dmesg-ramoops-0",
        "/sys/fs/pstore/dmesg-ramoops-1",
        "/proc/last_kmsg",
    };
    char keep[14][240];
    unsigned long total = 0;
    for (unsigned long p = 0; p < sizeof(paths) / sizeof(paths[0]); p++) {
        FILE *pf = fopen(paths[p], "r");
        char line[1024];
        if (!pf) continue;
        while (fgets(line, sizeof(line), pf)) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = 0;
            if (strstr(line, "frost") || strstr(line, "FROST") || strstr(line, "Frost") ||
                strstr(line, "CFI failure") || strstr(line, "Unable to handle") ||
                strstr(line, "Internal error") || strstr(line, "Call trace") ||
                strstr(line, "pc : ") || strstr(line, "Kernel panic")) {
                snprintf(keep[total % 14], sizeof(keep[0]), "%.239s", line);
                total++;
            }
        }
        fclose(pf);
    }
    if (total == 0) {
        frost_dbg("PSTORE none");
        return;
    }
    unsigned long show = total < 14 ? total : 14;
    unsigned long start = total - show;
    puts("    Last boot kernel log (crash lines):");
    for (unsigned long i = 0; i < show; i++) {
        printf("      %s\n", keep[(start + i) % 14]);
        frost_dbg("PSTORE %s", keep[(start + i) % 14]);
    }
#else
#endif
}
#endif

static void frost_stage_check_prev(void)
{
#if FROST_LDBG
    char prev[256];
    ssize_t n;
    int fd = open("/data/local/tmp/frost_stage.txt", O_RDONLY);
    if (fd < 0)
        return;
    n = read(fd, prev, sizeof(prev) - 1);
    close(fd);
    if (n <= 0) {
        frost_stage_done();
        return;
    }
    prev[n] = 0;
    putchar('\n');
    frost_rule();
    frost_err("PREVIOUS RUN REBOOTED THIS DEVICE");
    printf("    At stage : %s\n", prev);
    puts("    This stage rebooted the device last time; see /data/local/tmp/frost_debug.log");
    frost_rule();
    frost_dbg("PREVIOUS_RUN_REBOOTED stage=%s", prev);
    frost_show_pstore();
    frost_stage_done();
#else
#endif
}

#if FROST_LDBG
static void frost_show_klog(void)
{
#if FROST_LDBG
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    char keep[12][240];
    unsigned long total = 0;
    char buf[1024];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        char *msg = strchr(buf, ';');
        msg = msg ? msg + 1 : buf;
        char *nl = strchr(msg, '\n');
        if (nl) *nl = 0;
        if (strstr(msg, "frost") || strstr(msg, "FROST") || strstr(msg, "Frost") ||
            strstr(msg, "CFI failure") || strstr(msg, "Unable to handle") ||
            strstr(msg, "Internal error") || strstr(msg, "Call trace") ||
            strstr(msg, "syndrome") || strstr(msg, "Kernel panic")) {
            snprintf(keep[total % 12], sizeof(keep[0]), "%.239s", msg);
            total++;
        }
        if (total > 4000) break;
    }
    close(fd);
    if (total == 0) return;
    unsigned long show = total < 12 ? total : 12;
    unsigned long start = total - show;
    puts("    Kernel log (frost / fault lines):");
    for (unsigned long i = 0; i < show; i++) {
        printf("      %s\n", keep[(start + i) % 12]);
        frost_dbg("KLOG %s", keep[(start + i) % 12]);
    }
#else
#endif
}
#else
#define frost_show_klog() do {} while (0)
#endif

static const unsigned char *frost_key(void)
{
    static unsigned char key[32];
    static int state = 0;
    int i;
    if (state) return state > 0 ? key : NULL;
    const char *env = getenv("FROST_DK");
    if (env && strlen(env) >= 64) {
        int ok = 1;
        for (i = 0; i < 32; i++) {
            unsigned v = 0;
            if (sscanf(env + 2 * i, "%2x", &v) != 1) { ok = 0; break; }
            key[i] = (unsigned char)v;
        }
        if (ok) { state = 1; return key; }
    }
#if defined(FROST_KB) && defined(FROST_MB)
    {
        static const unsigned char ko[] = { FROST_KB };
        static const unsigned char mb[] = { FROST_MB };
        for (i = 0; i < 32; i++) key[i] = ko[i] ^ mb[i];
        state = 1;
        return key;
    }
#else
    state = -1;
    return NULL;
#endif
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

static void chacha_block(const uint32_t in[16], unsigned char out[64])
{
    uint32_t x[16];
    int i;
    for (i = 0; i < 16; i++) x[i] = in[i];
#define RL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) x[a] += x[b], x[d] = RL(x[d] ^ x[a], 16), x[c] += x[d], x[b] = RL(x[b] ^ x[c], 12), x[a] += x[b], x[d] = RL(x[d] ^ x[a], 8), x[c] += x[d], x[b] = RL(x[b] ^ x[c], 7)
    for (i = 0; i < 10; i++) {
        QR(0, 4, 8, 12); QR(1, 5, 9, 13); QR(2, 6, 10, 14); QR(3, 7, 11, 15);
        QR(0, 5, 10, 15); QR(1, 6, 11, 12); QR(2, 7, 8, 13); QR(3, 4, 9, 14);
    }
#undef QR
#undef RL
    for (i = 0; i < 16; i++) { uint32_t v = x[i] + in[i]; out[4 * i] = (unsigned char)v; out[4 * i + 1] = (unsigned char)(v >> 8); out[4 * i + 2] = (unsigned char)(v >> 16); out[4 * i + 3] = (unsigned char)(v >> 24); }
}

static void chacha_xor(const unsigned char key[32], const unsigned char nonce[12], unsigned char *data, size_t len)
{
    static const char sig[] = "expand 32-byte k";
    uint32_t st[16];
    int i;
    st[0] = rd32((const unsigned char *)sig); st[1] = rd32((const unsigned char *)sig + 4);
    st[2] = rd32((const unsigned char *)sig + 8); st[3] = rd32((const unsigned char *)sig + 12);
    for (i = 0; i < 8; i++) st[4 + i] = rd32(key + 4 * i);
    st[12] = 0; st[13] = rd32(nonce); st[14] = rd32(nonce + 4); st[15] = rd32(nonce + 8);
    size_t off = 0;
    while (off < len) {
        unsigned char ks[64];
        size_t n = len - off < 64 ? len - off : 64, j;
        chacha_block(st, ks);
        for (j = 0; j < n; j++) data[off + j] ^= ks[j];
        off += n; st[12]++;
    }
}

static int frost_decrypt(unsigned char *buf, size_t *size)
{
    const unsigned char *key;
    size_t clen;
    unsigned char nonce[12];
    if (*size < 16 || memcmp(buf, "FRZ1", 4) != 0) return 0;
    key = frost_key();
    if (!key) return -1;
    memcpy(nonce, buf + 4, 12);
    clen = *size - 16;
    chacha_xor(key, nonce, buf + 16, clen);
    memmove(buf, buf + 16, clen);
    *size = clen;
    return 1;
}

static int frost_channel(uint32_t cmd, int64_t *result, struct frost_loader_caps *caps)
{
    struct frost_hs hs;
    long direct;
    int fd;

    memset(&hs, 0, sizeof(hs));
    hs.magic1 = (uint32_t)FROST_MAGIC1;
    hs.magic2 = (uint32_t)FROST_MAGIC2;
    hs.cmd = cmd;

    int nfd = g_node_path[0] ? open(g_node_path, O_RDWR | O_CLOEXEC) : -1;
    if (nfd >= 0) {
        int nr = ioctl(nfd, (unsigned long)(FROST_NODE_BASE | cmd), &hs);
        close(nfd);
        if (nr == 0 && hs.magic1 == FROST_ACK1 && hs.magic2 == FROST_ACK2) {
            if (result) *result = hs.result;
            if (caps) {
                caps->version = hs.version; caps->hwbp = hs.hwbp;
                caps->brps = hs.brp; caps->wrps = hs.wrp;
                caps->max_points = hs.max_points; caps->hidden = 0;
            }
            frost_dbg("node channel cmd=%u result=%lld", cmd, (long long)hs.result);
            return 1;
        }
        frost_dbg("node channel cmd=%u failed nr=%d errno=%d", cmd, nr, errno);
    }

    syscall(__NR_reboot, (uint32_t)FROST_MAGIC1, (uint32_t)FROST_MAGIC2, cmd, &hs);
    if (hs.magic1 == FROST_ACK1 && hs.magic2 == FROST_ACK2) {
        if (result) *result = hs.result;
        if (caps) {
            caps->version = hs.version; caps->hwbp = hs.hwbp;
            caps->brps = hs.brp; caps->wrps = hs.wrp;
            caps->max_points = hs.max_points; caps->hidden = 0;
        }
        return 1;
    }

    errno = 0;
    if (cmd == FROST_OPEN) {
        direct = syscall(__NR_reboot, (uint32_t)FROST_MAGIC1, (uint32_t)FROST_MAGIC2,
                         FROST_OPEN, 0);
        if (direct < 0 || direct > INT_MAX) return 0;
        if (result) *result = direct;
        return 1;
    }
    if (cmd == FROST_PING) {
        direct = syscall(__NR_reboot, (uint32_t)FROST_MAGIC1, (uint32_t)FROST_MAGIC2,
                         FROST_OPEN, 0);
        if (direct < 0 || direct > INT_MAX) return 0;
        fd = (int)direct;
        if (caps && ioctl(fd, FROST_IOC_CAPS, caps) != 0) {
            close(fd);
            return 0;
        }
        close(fd);
        return 1;
    }
    if (cmd == FROST_UNLOAD) {
        direct = syscall(__NR_reboot, (uint32_t)FROST_MAGIC1, (uint32_t)FROST_MAGIC2,
                         FROST_UNLOAD, 0);
        if (direct < 0) {
            int saved = errno;
            if (saved == EINVAL) return 0;
            direct = -saved;
        }
        if (result) *result = direct;
        return 1;
    }
    return 0;
}

static int frost_runtime_selftest(void)
{
    volatile uint64_t source = UINT64_C(0x46524f5354323535);
    uint64_t output = 0;
    struct frost_rw request;
    int64_t opened = -1;
    int pid = getpid();
    int fd, count, ok = 0;
    char ss[320];

    snprintf(ss, sizeof(ss), "selftest_open profile=%s", g_dbg_profile);
    frost_stage_mark(ss); frost_dbg("STAGE %s", ss);
    if (!frost_channel(FROST_OPEN, &opened, NULL) || opened < 0 ||
        opened > INT_MAX)
        return 0;
    fd = (int)opened;
    snprintf(ss, sizeof(ss), "selftest_attach profile=%s", g_dbg_profile);
    frost_stage_mark(ss); frost_dbg("STAGE %s", ss);
    if (ioctl(fd, FROST_IOC_ATTACH, &pid) != 0)
        goto out;
    request.addr = (uint64_t)(uintptr_t)&source;
    request.size = sizeof(source);
    request.buf = (uint64_t)(uintptr_t)&output;
    snprintf(ss, sizeof(ss), "selftest_read profile=%s", g_dbg_profile);
    frost_stage_mark(ss); frost_dbg("STAGE %s", ss);
    count = ioctl(fd, FROST_IOC_READ, &request);
    ok = count == (int)sizeof(source) && output == source;
    frost_dbg("selftest_read count=%d match=%d", count, (int)(output == source));
out:
    close(fd);
    return ok;
}

static int resident(struct frost_loader_caps *caps)
{
    memset(caps, 0, sizeof(*caps));
    return frost_channel(FROST_PING, NULL, caps);
}

static const char *failure_reason(int error)
{
    switch (error) {
    case EPERM: case EACCES: return "Root permission, SELinux policy, or module loading policy blocked the load.";
    case ENOSYS: return "This kernel does not provide module loading.";
    case ENOEXEC: return "Kernel ABI, vermagic, architecture, or module format mismatch.";
    case EINVAL: return "Kernel rejected the module format, configuration, or initialization.";
    case ENOENT: return "A required kernel symbol or dependency is unavailable.";
    case EEXIST: return "A module with this identity is already resident.";
    case ENOMEM: return "Insufficient memory to load the module.";
    case EOPNOTSUPP: return "A required kernel facility is unavailable.";
#ifdef EKEYREJECTED
    case EKEYREJECTED: return "Kernel rejected the module signature or signing key.";
#endif
#ifdef ENOKEY
    case ENOKEY: return "A required module signing key is unavailable.";
#endif
    case EBUSY: return "A required kernel resource is busy.";
    default: return "Kernel module loading failed.";
    }
}

static void *read_module(const char *path, size_t *size)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(Elf64_Ehdr) || st.st_size > 64 * 1024 * 1024) {
        close(fd); errno = EINVAL; return NULL;
    }
    *size = (size_t)st.st_size;
    unsigned char *buffer = malloc(*size);
    if (!buffer) { close(fd); return NULL; }
    size_t done = 0;
    while (done < *size) {
        ssize_t count = read(fd, buffer + done, *size - done);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { int saved = count < 0 ? errno : EIO; free(buffer); close(fd); errno = saved; return NULL; }
        done += (size_t)count;
    }
    close(fd);
    if (frost_decrypt(buffer, size) < 0) { free(buffer); errno = ENOKEY; return NULL; }
    if (*size < sizeof(Elf64_Ehdr)) { free(buffer); errno = ENOEXEC; return NULL; }
    Elf64_Ehdr header;
    memcpy(&header, buffer, sizeof(header));
    if (memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64 ||
        header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_machine != EM_AARCH64 || header.e_type != ET_REL) {
        free(buffer); errno = ENOEXEC; return NULL;
    }
    return buffer;
}

static int vermagic_slot(unsigned char *image, size_t size, size_t *offset, size_t *length)
{
    Elf64_Ehdr h;
    memcpy(&h, image, sizeof(h));
    if (h.e_shentsize != sizeof(Elf64_Shdr) || !h.e_shnum || h.e_shstrndx >= h.e_shnum ||
        h.e_shoff > size || (size_t)h.e_shnum > (size - h.e_shoff) / sizeof(Elf64_Shdr)) return 0;
    Elf64_Shdr strings;
    memcpy(&strings, image + h.e_shoff + h.e_shstrndx * sizeof(strings), sizeof(strings));
    if (strings.sh_offset > size || strings.sh_size > size - strings.sh_offset) return 0;
    for (unsigned int i = 0; i < h.e_shnum; i++) {
        Elf64_Shdr section;
        memcpy(&section, image + h.e_shoff + i * sizeof(section), sizeof(section));
        if (section.sh_name >= strings.sh_size || section.sh_offset > size || section.sh_size > size - section.sh_offset) continue;
        const char *name = (const char *)image + strings.sh_offset + section.sh_name;
        size_t max_name = strings.sh_size - section.sh_name;
        if (!memchr(name, 0, max_name) || strcmp(name, ".modinfo")) continue;
        size_t position = 0;
        while (position < section.sh_size) {
            unsigned char *entry = image + section.sh_offset + position;
            unsigned char *end = memchr(entry, 0, section.sh_size - position);
            if (!end) return 0;
            size_t bytes = (size_t)(end - entry);
            if (bytes > 9 && !memcmp(entry, "vermagic=", 9)) {
                *offset = section.sh_offset + position + 9;
                *length = bytes - 9;
                return 1;
            }
            position += bytes + 1;
        }
    }
    return 0;
}

struct kerr { int kind; char detail[512]; };

static int flags_subset(const char *ours, const char *theirs)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", ours);
    char *save = NULL, *tok = strtok_r(tmp, " ", &save);
    while (tok) {
        if (!strcmp(tok, "modversions")) {
            tok = strtok_r(NULL, " ", &save);
            continue;
        }
        size_t tl = strlen(tok);
        const char *p = theirs;
        int found = 0;
        while ((p = strstr(p, tok))) {
            char before = (p == theirs) ? ' ' : p[-1];
            char after = p[tl];
            if (before == ' ' && (after == ' ' || after == 0)) { found = 1; break; }
            p += tl;
        }
        if (!found) return 0;
        tok = strtok_r(NULL, " ", &save);
    }
    return 1;
}

static void capture_kerr(int fd, struct kerr *e)
{
    e->kind = 0; e->detail[0] = 0;
    if (fd < 0) return;
    char buf[16384];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        char *line = buf, *nl;
        while (line && *line) {
            nl = strchr(line, '\n');
            if (nl) *nl = 0;
            if (strstr(line, FROST_MODNAME)) {
                char *sb = strstr(line, "should be '");
                char *us = strstr(line, "Unknown symbol ");
                char *dv = strstr(line, "disagrees about version");
                if (sb) {
                    char *b = sb + strlen("should be '");
                    char *q = strchr(b, '\'');
                    if (q && q > b) {
                        size_t L = (size_t)(q - b);
                        if (L >= sizeof(e->detail)) L = sizeof(e->detail) - 1;
                        memcpy(e->detail, b, L); e->detail[L] = 0; e->kind = 1;
                    }
                } else if (us) {
                    char *b = us + strlen("Unknown symbol ");
                    char *sp = strpbrk(b, " (");
                    size_t L = sp ? (size_t)(sp - b) : strlen(b);
                    if (L >= sizeof(e->detail)) L = sizeof(e->detail) - 1;
                    memcpy(e->detail, b, L); e->detail[L] = 0; e->kind = 2;
                } else if (dv && e->kind != 1 && e->kind != 2) {
                    char *sym = strstr(dv, "symbol ");
                    if (sym) {
                        sym += 7;
                        size_t L = strlen(sym);
                        if (L >= sizeof(e->detail)) L = sizeof(e->detail) - 1;
                        memcpy(e->detail, sym, L); e->detail[L] = 0;
                    }
                    e->kind = 4;
                } else if (!e->kind) {
                    e->kind = 3;
                }
            }
            line = nl ? nl + 1 : NULL;
        }
    }
}



static int zero_section(unsigned char *image, size_t size, const char *name)
{
    Elf64_Ehdr h;
    Elf64_Shdr strings;
    unsigned int i;
    int hit = 0;

    if (size < sizeof(h)) return 0;
    memcpy(&h, image, sizeof(h));
    if (h.e_shentsize != sizeof(Elf64_Shdr) || !h.e_shnum || h.e_shstrndx >= h.e_shnum ||
        h.e_shoff > size || (size_t)h.e_shnum > (size - h.e_shoff) / sizeof(Elf64_Shdr)) return 0;
    memcpy(&strings, image + h.e_shoff + h.e_shstrndx * sizeof(strings), sizeof(strings));
    if (strings.sh_offset > size || strings.sh_size > size - strings.sh_offset) return 0;
    for (i = 0; i < h.e_shnum; i++) {
        size_t shp = h.e_shoff + i * sizeof(Elf64_Shdr);
        Elf64_Shdr section;
        const char *sname;
        size_t max_name;

        memcpy(&section, image + shp, sizeof(section));
        if (section.sh_name >= strings.sh_size) continue;
        sname = (const char *)image + strings.sh_offset + section.sh_name;
        max_name = strings.sh_size - section.sh_name;
        if (!memchr(sname, 0, max_name) || strcmp(sname, name)) continue;
        section.sh_size = 0;
        memcpy(image + shp, &section, sizeof(section));
        hit = 1;
    }
    return hit;
}

static int strip_versions(unsigned char *image, size_t size)
{
    Elf64_Ehdr h;
    if (size < sizeof(h)) return 0;
    memcpy(&h, image, sizeof(h));
    if (h.e_shentsize != sizeof(Elf64_Shdr) || !h.e_shnum || h.e_shstrndx >= h.e_shnum ||
        h.e_shoff > size || (size_t)h.e_shnum > (size - h.e_shoff) / sizeof(Elf64_Shdr)) return 0;
    Elf64_Shdr strings;
    memcpy(&strings, image + h.e_shoff + h.e_shstrndx * sizeof(strings), sizeof(strings));
    if (strings.sh_offset > size || strings.sh_size > size - strings.sh_offset) return 0;
    for (unsigned int i = 0; i < h.e_shnum; i++) {
        size_t shp = h.e_shoff + i * sizeof(Elf64_Shdr);
        Elf64_Shdr section;
        memcpy(&section, image + shp, sizeof(section));
        if (section.sh_name >= strings.sh_size) continue;
        const char *name = (const char *)image + strings.sh_offset + section.sh_name;
        size_t max_name = strings.sh_size - section.sh_name;
        if (!memchr(name, 0, max_name) || strcmp(name, "__versions")) continue;
        section.sh_size = 0;
        memcpy(image + shp, &section, sizeof(section));
        return 1;
    }
    return 0;
}

static int rewrite_release(unsigned char *image, size_t size,
                           const char *release)
{
    size_t offset = 0, slot = 0;
    char replacement[512];
    char *flags;
    int length;

    if (!release || !*release ||
        !vermagic_slot(image, size, &offset, &slot))
        return 0;
    flags = strchr((char *)image + offset, ' ');
    if (!flags)
        return 0;
    length = snprintf(replacement, sizeof(replacement), "%s%s", release, flags);
    if (length <= 0 || (size_t)length > slot)
        return 0;
    memset(image + offset, 0, slot);
    memcpy(image + offset, replacement, (size_t)length);
    return 1;
}

static int module_series_matches(unsigned char *image, size_t size,
                                 const char *expected_series)
{
    size_t offset = 0, length = 0, n;
    const char *value;

    if (!expected_series || !*expected_series ||
        !vermagic_slot(image, size, &offset, &length)) return 0;
    n = strlen(expected_series);
    value = (const char *)image + offset;
    if (length <= n || memcmp(value, expected_series, n)) return 0;
    return value[n] == '.' || value[n] == '-';
}

static int frost_is_kva(unsigned long a)
{
    return (a & 0xffff000000000000UL) == 0xffff000000000000UL;
}

static unsigned long frost_find_kln(void)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    char line[256];
    unsigned long addr = 0;
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            char *p = strstr(line, " kallsyms_lookup_name");
            if (!p) continue;
            char c = p[21];
            if (c != '\n' && c != '\t' && c != 0) continue;
            addr = strtoul(line, NULL, 16);
            break;
        }
        fclose(f);
    }
    if (!frost_is_kva(addr))
        addr = 0;
    return addr;
}

static int frost_write_all(int fd, const void *buffer, size_t length)
{
    const unsigned char *cursor = buffer;
    size_t written = 0;

    while (written < length) {
        ssize_t count = write(fd, cursor + written, length - written);

        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        written += (size_t)count;
    }
    return 0;
}

static unsigned long kallsyms_addr(const char *name)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    char line[256];
    unsigned long addr = 0;
    size_t nlen = strlen(name);

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long a;
        char type;
        char sym[160];

        if (sscanf(line, "%lx %c %159s", &a, &type, sym) != 3)
            continue;
        if (strlen(sym) == nlen && !strcmp(sym, name)) {
            addr = a;
            break;
        }
    }
    fclose(f);
    if (!frost_is_kva(addr))
        addr = 0;
    return addr;
}

static unsigned long kallsyms_addr_lowered(const char *name)
{
    char previous[16] = {0};
    ssize_t previous_len = -1;
    int changed = 0, kf;
    unsigned long addr;

    addr = kallsyms_addr(name);
    if (addr)
        return addr;

    kf = open("/proc/sys/kernel/kptr_restrict", O_RDWR | O_CLOEXEC);
    if (kf >= 0) {
        previous_len = read(kf, previous, sizeof(previous) - 1);
        if (previous_len > 0 && previous[0] != '0' &&
            lseek(kf, 0, SEEK_SET) >= 0 && !frost_write_all(kf, "0\n", 2))
            changed = 1;
    }
    if (changed || (previous_len > 0 && previous[0] == '0'))
        addr = kallsyms_addr(name);
    if (changed && previous_len > 0 && kf >= 0) {
        if (lseek(kf, 0, SEEK_SET) < 0 ||
            frost_write_all(kf, previous, (size_t)previous_len))
            frost_warn("Could not restore kernel.kptr_restrict; restore it before continuing.");
    }
    if (kf >= 0)
        close(kf);
    return addr;
}

static int bind_undefined_symbol(unsigned char *image, size_t size,
                                 const char *name, unsigned long value)
{
    Elf64_Ehdr h;
    unsigned int i;

    if (size < sizeof(h))
        return 0;
    memcpy(&h, image, sizeof(h));
    if (h.e_shentsize != sizeof(Elf64_Shdr) || !h.e_shnum ||
        h.e_shoff > size ||
        (size_t)h.e_shnum > (size - h.e_shoff) / sizeof(Elf64_Shdr))
        return 0;
    for (i = 0; i < h.e_shnum; i++) {
        Elf64_Shdr sec, str;
        size_t count, j;
        int bound = 0;

        memcpy(&sec, image + h.e_shoff + i * sizeof(Elf64_Shdr), sizeof(sec));
        if (sec.sh_type != SHT_SYMTAB || sec.sh_entsize != sizeof(Elf64_Sym))
            continue;
        if (sec.sh_offset > size || sec.sh_size > size - sec.sh_offset)
            continue;
        if (sec.sh_link >= h.e_shnum)
            continue;
        memcpy(&str, image + h.e_shoff + sec.sh_link * sizeof(Elf64_Shdr), sizeof(str));
        if (str.sh_offset > size || str.sh_size > size - str.sh_offset)
            continue;
        count = sec.sh_size / sizeof(Elf64_Sym);
        for (j = 0; j < count; j++) {
            Elf64_Sym sym;
            size_t symp = sec.sh_offset + j * sizeof(Elf64_Sym);
            const char *sn;
            size_t maxn;

            memcpy(&sym, image + symp, sizeof(sym));
            if (sym.st_shndx != SHN_UNDEF || sym.st_name >= str.sh_size)
                continue;
            sn = (const char *)image + str.sh_offset + sym.st_name;
            maxn = str.sh_size - sym.st_name;
            if (!memchr(sn, 0, maxn) || strcmp(sn, name))
                continue;
            sym.st_shndx = SHN_ABS;
            sym.st_value = value;
            memcpy(image + symp, &sym, sizeof(sym));
            bound = 1;
        }
        if (bound)
            return 1;
    }
    return 0;
}


static void frost_kallsyms_diag(const char *sym)
{
    char previous[16] = {0};
    ssize_t previous_len = -1;
    int kf, changed = 0;
    unsigned long sentinel, target;

    kf = open("/proc/sys/kernel/kptr_restrict", O_RDWR | O_CLOEXEC);
    if (kf >= 0) {
        previous_len = read(kf, previous, sizeof(previous) - 1);
        if (previous_len > 0 && previous[0] != '0' &&
            lseek(kf, 0, SEEK_SET) >= 0 && !frost_write_all(kf, "0\n", 2))
            changed = 1;
    }
    sentinel = kallsyms_addr("kallsyms_lookup_name");
    target = (sym && sym[0]) ? kallsyms_addr(sym) : 0;
    if (changed && previous_len > 0 && kf >= 0) {
        if (lseek(kf, 0, SEEK_SET) >= 0)
            (void)frost_write_all(kf, previous, (size_t)previous_len);
    }
    if (kf >= 0)
        close(kf);
    printf("    Kallsyms: userspace-readable=%s ; symbol-present=%s\n",
           sentinel ? "yes" : "no",
           target ? "yes" : (sentinel ? "no" : "unknown"));
}

static int frost_params(char *buf, size_t n)
{
    char previous[16] = {0};
    ssize_t previous_len = -1;
    int changed = 0;
    int kf = -1;
    unsigned long addr;

    buf[0] = 0;
    addr = frost_find_kln();
    if (addr) {
        snprintf(buf, n, "kln_addr=0x%lx", addr);
        return 0;
    }

    kf = open("/proc/sys/kernel/kptr_restrict", O_RDWR | O_CLOEXEC);
    if (kf >= 0) {
        previous_len = read(kf, previous, sizeof(previous) - 1);
        if (previous_len > 0 && previous[0] != '0' &&
            lseek(kf, 0, SEEK_SET) >= 0 && !frost_write_all(kf, "0\n", 2))
            changed = 1;
    }
    if (changed || (previous_len > 0 && previous[0] == '0'))
        addr = frost_find_kln();
    if (changed && previous_len > 0 && kf >= 0) {
        if (lseek(kf, 0, SEEK_SET) < 0 ||
            frost_write_all(kf, previous, (size_t)previous_len))
            frost_warn("Could not restore kernel.kptr_restrict (resets on reboot); continuing.");
    }
    if (kf >= 0) close(kf);
    if (addr) snprintf(buf, n, "kln_addr=0x%lx", addr);
    return 0;
}

static int detect_release(char *out, size_t n);

static int load_module(const char *path, const char *expected_series)
{
    size_t size = 0, offset = 0, slot = 0;
    unsigned char *image = read_module(path, &size);
    if (!image) {
#ifdef ENOKEY
        if (errno == ENOKEY) { frost_err("Authorization required. Launch Frost from the app."); return 1; }
#endif
        printf("%s  [-] Module payload: %s%s\n", C_RED, strerror(errno), C_RESET); return 1;
    }
    zero_section(image, size, "__trace_printk_fmt");
    zero_section(image, size, ".rela__trace_printk_fmt");
    int allow_compat = module_series_matches(image, size, expected_series);
    char release[256];
    int proactive_rewrite = 0;
    detect_release(release, sizeof(release));
    if (allow_compat && release[0])
        proactive_rewrite = rewrite_release(image, size, release);
    int km = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (km >= 0) lseek(km, 0, SEEK_END);

    char params[128];
    if (frost_params(params, sizeof(params))) {
        if (km >= 0) close(km);
        free(image);
        frost_err("Refusing to load while kernel.kptr_restrict is not restored.");
        return 1;
    }
    frost_dbg("params=[%s]", params);
    if (!params[0])
        frost_warn("Could not locate kallsyms_lookup_name; kernel symbols are hidden. Frost needs this to resolve.");

    syscall(__NR_delete_module, FROST_MODNAME, O_NONBLOCK);
    int rkp_dev = kallsyms_addr_lowered("uh_call") || kallsyms_addr_lowered("rkp_init") ||
                  kallsyms_addr_lowered("rkp_deferred_init") || kallsyms_addr_lowered("uh_init") ||
                  kallsyms_addr_lowered("rkp_cred_enable");
    if (rkp_dev) {
        frost_make_node_name();
        if (!g_node_name[0]) {
            frost_err("Could not generate a channel name.");
            return 1;
        }
        snprintf(params + strlen(params), sizeof(params) - strlen(params),
                 "%snode=%s", params[0] ? " " : "", g_node_name);
    }
    char stage[640];
    char probe_params[128];
    snprintf(probe_params, sizeof(probe_params), "%s%sprobe=1", params, params[0] ? " " : "");
    snprintf(stage, sizeof(stage), "probe_load profile=%s release=%s", g_dbg_profile, g_dbg_release);
    int probe_ret = -1;
    if (rkp_dev) {
        frost_info("Samsung kernel protection detected; skipping probe phase.");
        frost_dbg("probe skipped: rkp detected");
    } else {
    frost_stage_mark(stage);
    frost_dbg("STAGE %s", stage);
    frost_info("Probe (resolve-only) ...");
    fflush(stdout);
    sync();
    probe_ret = (int)syscall(__NR_init_module, image, size, probe_params);
    frost_dbg("probe_load ret=%d errno=%d", probe_ret, errno);
    if (probe_ret == 0) {
        frost_ok("Probe loaded (module + resolve OK); a reboot now would be from hook install.");
        for (int w = 0; w < 100; w++) {
            if (syscall(__NR_delete_module, FROST_MODNAME, O_NONBLOCK) < 0 && errno == ENOENT)
                break;
            usleep(20000);
        }
    }
    }
    frost_stage_done();

    snprintf(stage, sizeof(stage), "init_module method=1 profile=%s release=%s", g_dbg_profile, g_dbg_release);
    frost_stage_mark(stage);
    frost_dbg("STAGE %s", stage);
    frost_info("Method 1: direct load ...");
    fflush(stdout);
    sync();
    int result = (int)syscall(__NR_init_module, image, size, params);
    int error = errno;
    int rewrote = 0, stripped = 0, bound_sym = 0;
    struct kerr e;
    e.kind = 0; e.detail[0] = 0;

    for (int tries = 0; result != 0 && tries < 8; tries++) {
        capture_kerr(km, &e);
        int adapted = 0;
        if (allow_compat && e.kind == 1 && !rewrote &&
            vermagic_slot(image, size, &offset, &slot)) {
            char *ours = strchr((char *)image + offset, ' ');
            char *theirs = strchr(e.detail, ' ');
            if (ours && theirs && flags_subset(ours + 1, theirs + 1) && strlen(e.detail) <= slot) {
                frost_info("Method 2: vermagic rewrite + retry ...");
                memset(image + offset, 0, slot);
                memcpy(image + offset, e.detail, strlen(e.detail));
                rewrote = 1; adapted = 1;
            }
        } else if (allow_compat && e.kind == 4 && !stripped &&
                   strip_versions(image, size)) {
            frost_info("Method 3: validated series ABI compatibility retry ...");
            stripped = 1; adapted = 1;
        } else if (allow_compat && e.kind == 2 && e.detail[0]) {
            unsigned long sval = kallsyms_addr_lowered(e.detail);
            if (sval && bind_undefined_symbol(image, size, e.detail, sval)) {
                frost_info("Method 4: binding unexported kernel symbol + retry ...");
                bound_sym = 1; adapted = 1;
            }
        }
        if (!adapted) break;
        snprintf(stage, sizeof(stage), "init_module method=%d profile=%s release=%s", tries + 2, g_dbg_profile, g_dbg_release);
        frost_stage_mark(stage);
        frost_dbg("STAGE %s", stage);
        sync();
        result = (int)syscall(__NR_init_module, image, size, params);
        error = errno;
    }
    frost_stage_done();
    frost_dbg("init_module final ret=%d errno=%d kind=%d detail=[%s]", result, error, e.kind, e.detail);
    free(image);

    if (result != 0) {
        if (km >= 0) close(km);
        putchar('\n'); frost_rule();
        frost_err("LOAD FAILED");
        if (error == ENOSYS) {
            puts("    This kernel does not support loadable kernel modules, so Frost cannot run on it.");
            frost_rule();
            return 1;
        }
        printf("    Reason : %s\n", failure_reason(error));
        if (e.kind == 1) {
            puts("    Type   : vermagic mismatch");
            printf("    Needs  : %s\n", e.detail);
        } else if (e.kind == 2) {
            puts("    Type   : missing kernel symbol");
            printf("    Symbol : %s\n", e.detail);
            frost_kallsyms_diag(e.detail);
            if (strstr(e.detail, "kprobe"))
                frost_warn("This kernel has kprobes disabled; Frost cannot run on it.");
        } else if (e.kind == 4) {
            puts("    Type   : module ABI / symbol version mismatch");
            if (e.detail[0]) printf("    Symbol : %s\n", e.detail);
        }
        printf("    Tried  : direct load%s%s%s\n",
               (proactive_rewrite || rewrote) ? ", vermagic rewrite" : "",
               stripped ? ", validated series ABI retry" : "",
               bound_sym ? ", unexported symbol bind" : "");
        printf("    Code   : %s (errno %d)\n", strerror(error), error);
        int sig = 0;
#ifdef EKEYREJECTED
        if (error == EKEYREJECTED) sig = 1;
#endif
#ifdef ENOKEY
        if (error == ENOKEY) sig = 1;
#endif
        if (sig) {
            puts("    Note   : This kernel enforces module signing. Frost cannot load on this device.");
            puts("========================================");
            return 1;
        }
        frost_show_klog();
        frost_rule();
        frost_warn("Send this screen + your Kernel_Information zip in Frost Chat.");
        return 1;
    }

    struct frost_loader_caps caps;
    memset(&caps, 0, sizeof(caps));
    frost_info("Verifying driver integrity ...");
    fflush(stdout);
    int answered = 0, _try;
    for (_try = 0; _try < 25; _try++) {
        answered = frost_channel(FROST_PING, NULL, &caps);
        if (answered)
            break;
        usleep(100000);
    }
    frost_dbg("caps answered=%d version=%u hwbp=%u points=%u", answered, caps.version, caps.hwbp, caps.max_points);
    if (!answered || caps.version != FROST_VERSION || !caps.hwbp || !caps.max_points) {
        putchar('\n'); frost_rule();
        frost_err("MODULE INSERTED, CHANNEL NOT VERIFIED");
        if (!answered)
            puts("    Channel: resident did not answer the handshake.");
        else
            printf("    Caps   : version %u (need %u), hwbp %u, points %u\n", caps.version, FROST_VERSION, caps.hwbp, caps.max_points);
        if (km >= 0) close(km);
        frost_show_klog();
        frost_rule();
        frost_warn("Send this screen + your Kernel_Information zip in Frost Chat.");
        return 1;
    }
    frost_stage_mark("selftest");
    frost_dbg("STAGE selftest profile=%s release=%s", g_dbg_profile, g_dbg_release);
    int selftest_ok = frost_runtime_selftest();
    frost_stage_done();
    frost_dbg("selftest result=%d", selftest_ok);
    if (!selftest_ok) {
        if (km >= 0) close(km);
        putchar('\n'); frost_rule();
        frost_err("DRIVER RUNTIME SELF-CHECK FAILED");
        puts("    The channel opened, but attach/read verification did not pass.");
        frost_show_klog();
        frost_rule();
        return 1;
    }
    if (km >= 0) close(km);
    frost_rule();
    frost_ok("Frost Driver loaded successfully.");
    (void)caps;
    return 0;
}

static int parse_profile(const char *line, struct frost_profile *p)
{
    char extra;
    int count = sscanf(line, "%95s %23s %23s %23s %23s %255s %127s %c", p->id, p->series, p->android, p->pages, p->mode, p->release, p->file, &extra);
    if (count != 7 || strchr(p->file, '/') || strstr(p->file, "..")) return 0;
    if (strcmp(p->mode, "kmi") && strcmp(p->mode, "exact") && strcmp(p->mode, "series")) return 0;
    char *end;
    long pages = strtol(p->pages, &end, 10);
    if (*end || (pages != 4096 && pages != 16384 && pages != 65536)) return 0;
    return 1;
}

static int match_profile(const struct frost_profile *p, const char *release, long pages)
{
    unsigned int major, minor;
    char series[24];
    if (sscanf(release, "%u.%u", &major, &minor) != 2) return 0;
    snprintf(series, sizeof(series), "%u.%u", major, minor);
    if (strcmp(p->series, series) || strtol(p->pages, NULL, 10) != pages) return 0;
    if (!strcmp(p->mode, "exact")) return !strcmp(p->release, release) ? 3 : 0;
    if (!strcmp(p->mode, "series")) return 1;
    const char *android = strstr(release, "-android");
    if (!android) return 0;
    android += 8;
    size_t digits = strspn(android, "0123456789");
    if (!digits || digits != strlen(p->android) || strncmp(android, p->android, digits)) return 0;
    if (android[digits] != '-' && android[digits] != '.' && android[digits] != '\0') return 0;
    return 2;
}

static int detect_release(char *out, size_t n)
{
    struct utsname system;
    FILE *f;
    int spoof = 0;

    out[0] = 0;
    if (uname(&system) == 0)
        snprintf(out, n, "%s", system.release);
    f = fopen("/proc/version", "r");
    if (f) {
        char line[512], rel[160] = {0};
        if (fgets(line, sizeof(line), f) &&
            sscanf(line, "Linux version %159s", rel) == 1 && rel[0] &&
            out[0] && strcmp(rel, out) != 0) {
            snprintf(out, n, "%s", rel);
            spoof = 1;
        }
        fclose(f);
    }
    return spoof;
}

static int run_bundle(const char *directory, int check, int list)
{
    struct utsname system;
    if (uname(&system) != 0) { puts("[-] Cannot detect kernel release."); return 1; }
    char release[256];
    int spoof = detect_release(release, sizeof(release));
    long pages = sysconf(_SC_PAGESIZE);
    printf("%s  [*] Kernel release : %s%s%s\n", C_CYN, C_RESET, release, C_RESET);
    if (spoof) frost_warn("uname release is spoofed; using /proc/version real release.");
    printf("%s  [*] Architecture   : %s%s ; page size %ld\n", C_CYN, C_RESET, system.machine, pages);
    if (strcmp(system.machine, "aarch64")) { frost_err("This package requires an ARM64 kernel."); return 1; }
    if (!check && !list) {
        frost_stage_check_prev();
        frost_dbg("==== session release=%s pages=%ld arch=%s ====", release, pages, system.machine);
    }
    char manifest[PATH_MAX];
    if (snprintf(manifest, sizeof(manifest), "%s/profiles.tsv", directory) >= (int)sizeof(manifest)) return 1;
    FILE *fp = fopen(manifest, "r");
    if (!fp) { frost_err("Embedded profile manifest is missing."); return 1; }
    char line[1024];
    struct frost_profile chosen = {0};
    int best = 0, ambiguous = 0, profiles = 0;
    while (fgets(line, sizeof(line), fp)) {
        struct frost_profile current;
        if (!parse_profile(line, &current)) { fclose(fp); puts("[-] Embedded profile manifest is invalid."); return 1; }
        profiles++;
        if (list) printf("[*] %s: kernel %s, Android KMI %s, page %s, mode %s\n", current.id, current.series, current.android, current.pages, current.mode);
        int match = match_profile(&current, release, pages);
        if (match > best) { best = match; chosen = current; ambiguous = 0; }
        else if (match && match == best) ambiguous = 1;
    }
    int read_error = ferror(fp);
    fclose(fp);
    if (read_error || !profiles) { puts("[-] Embedded profile manifest is unreadable or empty."); return 1; }
    if (list) return 0;
    if (!best || ambiguous) {
        putchar('\n'); frost_rule();
        frost_err("NO MATCHING PROFILE");
        printf("    Kernel : %s\n", release);
        printf("    Reason : %s\n", ambiguous ? "more than one profile matches this kernel" : "no embedded profile matches this kernel series / page size");
        frost_rule();
        frost_warn("Send this screen + your Kernel_Information zip in Frost Chat.");
        return 1;
    }
    printf("%s  [*] Selected       : %s%s%s (series %s)\n", C_CYN, C_RESET, chosen.id, C_RESET, chosen.series);
    snprintf(g_dbg_profile, sizeof(g_dbg_profile), "%s", chosen.id);
    snprintf(g_dbg_release, sizeof(g_dbg_release), "%s", release);
    frost_dbg("selected profile=%s series=%s mode=%s release=%s", chosen.id, chosen.series, chosen.mode, release);
    frost_info("Loading kernel module ...");
    if (check) { frost_ok("Profile match found. Module loading has not been tested."); return 0; }
    if (geteuid() != 0) { frost_err("Run as root."); return 1; }
    struct frost_loader_caps caps;
    if (resident(&caps)) {
        if (caps.version == FROST_VERSION && caps.hwbp && caps.max_points) {
            if (!frost_runtime_selftest()) {
                frost_err("Existing Frost runtime self-check failed.");
                return 1;
            }
            frost_ok("Frost Driver is already active.");
            return 0;
        }
        frost_err("A different Frost driver version is already resident.");
        puts("    Reboot once before loading this build; an in-place hidden-module replacement is refused.");
        return 1;
    }
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", directory, chosen.file) >= (int)sizeof(path)) return 1;
    return load_module(path, chosen.series);
}

int main(int argc, char **argv)
{
    g_color = isatty(STDOUT_FILENO);
    frost_banner();
    const char *dir = NULL;
    int ai = 1;
    if (argc > 2 && !strcmp(argv[1], "--bundle")) { dir = argv[2]; ai = 3; }
    const char *cmd = (argc > ai) ? argv[ai] : NULL;
    if (cmd && (!strcmp(cmd, "--unload") || !strcmp(cmd, "-u"))) {
        int64_t unload_result = 0;
        if (geteuid() != 0) { frost_err("Run as root."); return 1; }
        if (!frost_channel(FROST_UNLOAD, &unload_result, NULL)) { frost_err("No responsive Frost resident was found."); return 1; }
        if (unload_result == -EBUSY) { frost_err("Frost is still in use; close the active client first."); return 1; }
        if (unload_result == -EOPNOTSUPP) { frost_err("Hidden production Frost requires a reboot to unload safely."); return 1; }
        if (unload_result != 0) { frost_err("Frost channel shutdown was refused."); return 1; }
        frost_ok("Resident Frost channel disabled.");
        return 0;
    }
    int check = cmd && !strcmp(cmd, "--check");
    int list = cmd && !strcmp(cmd, "--list");
    if (cmd && !check && !list) {
        if (geteuid() != 0) { frost_err("Run as root."); return 1; }
        return load_module(cmd, NULL);
    }
    if (!check && !list && geteuid() != 0) { frost_err("Run Frost loader as root."); return 1; }
    if (!dir) { frost_err("Loader was not invoked through its bundle."); return 1; }
    return run_bundle(dir, check, list);
}
