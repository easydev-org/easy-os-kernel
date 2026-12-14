/* M18 block-device client (ring 3).
 * Requests sectors 0 and 1 from the block server; reads the returned data from
 * the SAME shared page (zero-copy). Verifies sector 0 against a known marker.
 *
 * Cap slots (0 = clock): 2 = shared page, 3 = ep60 SEND, 4 = ep61 RECV. */

#define SYS_LOG 1
#define SYS_EXIT 2
#define SYS_SEND 10
#define SYS_RECV 11
#define SYS_SHARED_MAP 24

#define PAGE_SLOT 1
#define REQ_EP 60
#define REP_EP 61

static inline long sc1(long n, long a) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "D"(a) : "memory", "rcx", "r11");
    return r;
}
static inline long sc3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
                     : "memory", "rcx", "r11");
    return r;
}
static void sys_log(long t) { sc1(SYS_LOG, t); }
static void sys_exit(void) { sc1(SYS_EXIT, 0); for (;;) {} }

static int starts_with(const volatile char *a, const char *b) {
    for (long i = 0; b[i]; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

long _start(void) {
    sys_log(0xF101);                         /* BLK_CLIENT_UP */
    long va = sc1(SYS_SHARED_MAP, PAGE_SLOT);
    if (va <= 0) { sys_log(0xFBAD); sys_exit(); }
    volatile char *page = (volatile char *)va;

    int ok = 0;
    /* sector 0: expect the disk marker. */
    sc3(SYS_SEND, REQ_EP, 0, -1);
    long rc0 = sc1(SYS_RECV, REP_EP);
    if (rc0 == 0 && starts_with(page, "EASYFS03")) ok++;

    /* sector 1: just request it (content unspecified) to exercise the path. */
    sc3(SYS_SEND, REQ_EP, 1, -1);
    long rc1 = sc1(SYS_RECV, REP_EP);
    if (rc1 == 0) ok++;

    sys_log(0xF100 + ok);                    /* 0xF100 + ok (expect 0xF102) */
    sys_exit();
    return 0;
}
