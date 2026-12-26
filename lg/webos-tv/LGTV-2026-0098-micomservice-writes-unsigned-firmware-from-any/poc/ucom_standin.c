/*
 * ucom_standin.c - stand-in for the micom UCOM transport, loaded with
 * LD_PRELOAD under qemu-user so the shipped micomservice, libmicom_misc and
 * libmicom_cmnio run unchanged down to the HAL boundary.
 *
 * HAL_UCOM_Initialize / HAL_UCOM_WriteCommand / HAL_UCOM_ReadCommand /
 * HAL_UCOM_WholeChipReset are the four exports of the vendor libhal_ucom.so
 * (bsppart); libmicom_cmnio's micom_write() and micom_read() call them. This
 * library carries the same soname, so it takes the vendor library's place. Here they acknowledge every frame and record it, and a read of
 * command 0xA4 (Zerowatt version) returns the 7 bytes in $UCOM_VERSION.
 *
 * Also recorded: every fopen() of the process (path and mode), every
 * PmLog line micomservice emits, and the luna reply. LSMessage accessors are
 * answered from a two-word fake message {payload, reply}. g_usleep() returns
 * at once; the flash sequence sleeps 60 ms per frame, which changes nothing
 * but the run time.
 *
 * Every event is one text line appended to the file named by $UCOM_LOG.
 */
typedef unsigned int size_t;
typedef __builtin_va_list va_list;
#define va_start(a, b) __builtin_va_start(a, b)
#define va_end(a) __builtin_va_end(a)

extern int open(const char *, int, ...);
extern int write(int, const void *, size_t);
extern int close(int);
extern void *fdopen(int, const char *);
extern int vsnprintf(char *, size_t, const char *, va_list);
extern int snprintf(char *, size_t, const char *, ...);
extern char *getenv(const char *);
extern size_t strlen(const char *);

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_APPEND 02000
#define O_LARGEFILE 0400000

static void emit(const char *fmt, ...)
{
    char line[1024];
    va_list ap;
    const char *path = getenv("UCOM_LOG");
    int fd, n;
    if (!path)
        return;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n > (int)sizeof(line) - 2)
        n = sizeof(line) - 2;
    line[n++] = '\n';
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        write(fd, line, n);
        close(fd);
    }
}

static void hexline(const char *tag, const unsigned char *b, unsigned len)
{
    char hex[3 * 64 + 1];
    static const char d[] = "0123456789abcdef";
    unsigned i, o = 0;
    for (i = 0; i < len && i < 64; i++) {
        hex[o++] = d[b[i] >> 4];
        hex[o++] = d[b[i] & 15];
        hex[o++] = ' ';
    }
    hex[o ? o - 1 : 0] = 0;
    emit("%s len=%u %s", tag, len, hex);
}

/* ---- the UCOM device -------------------------------------------------- */
int HAL_UCOM_Initialize(void *a, void *b)
{
    emit("UCOM init");
    return 0;
}

int HAL_UCOM_WriteCommand(unsigned char *buf, unsigned short len)
{
    hexline("UCOM write", buf, len);
    return 0;
}

int HAL_UCOM_ReadCommand(unsigned char cmd, unsigned short len, unsigned char *buf)
{
    const char *v = getenv("UCOM_VERSION");
    unsigned i;
    for (i = 0; i < len; i++)
        buf[i] = 0;
    if (cmd == 0xa4 && v)
        for (i = 0; i < len && v[i]; i++)
            buf[i] = (unsigned char)v[i];
    hexline(cmd == 0xa4 ? "UCOM read cmd=0xa4" : "UCOM read", buf, len);
    return 0;
}

int HAL_UCOM_WholeChipReset(void)
{
    emit("UCOM whole-chip reset");
    return 0;
}

/* ---- file opens ------------------------------------------------------- */
void *fopen(const char *path, const char *mode)
{
    int flags = O_RDONLY, fd;
    if (mode[0] == 'w')
        flags = O_WRONLY | O_CREAT | O_TRUNC;
    else if (mode[0] == 'a')
        flags = O_WRONLY | O_CREAT | O_APPEND;
    if (mode[1] == '+' || (mode[1] && mode[2] == '+'))
        flags = (flags & ~3) | O_RDWR;
    fd = open(path, flags | O_LARGEFILE, 0666);
    emit("FOPEN %s mode=%s fd=%d", path, mode, fd);
    return fd < 0 ? (void *)0 : fdopen(fd, mode);
}

/* 11.2.0 builds are compiled with 64-bit file offsets and import fopen64. */
void *fopen64(const char *path, const char *mode)
{
    return fopen(path, mode);
}

/* ---- logging ---------------------------------------------------------- */
static int pmctx[4] = {7, 0, 0, 0};   /* level 7: every message passes */

int PmLogGetContext(const char *name, void **ctx)
{
    *ctx = pmctx;
    return 0;
}

int _PmLogMsgKV(void *ctx, int level, unsigned flags, const char *msgid,
                unsigned kvcount, const char *kv, const char *x, const char *fmt, ...)
{
    char text[900];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt ? fmt : "", ap);
    va_end(ap);
    emit("LOG %s %s", msgid ? msgid : "-", text);
    return 0;
}

void g_usleep(unsigned long us) { }

/* Board-info DILE: no board in emulation. Controller::init() logs the
 * failure and leaves the WEE-task flag at 0, the path every non-WEE model
 * takes. */
int DILE_BOARDINFO_Initialze(void)
{
    emit("BOARDINFO init -> unavailable");
    return -1;
}

/* ---- luna message ----------------------------------------------------- */
struct fake_msg { const char *payload; };

const char *LSMessageGetPayload(void *m) { return ((struct fake_msg *)m)->payload; }
void LSMessageRef(void *m) { }
void LSMessageUnref(void *m) { }
int LSMessageIsHubErrorMessage(void *m) { return 0; }
int LSMessageRespond(void *m, const char *reply, void *err)
{
    emit("REPLY %s", reply);
    return 1;
}
