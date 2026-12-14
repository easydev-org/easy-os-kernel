/* Writable filesystem server (ring 3) — easyfs with create.
 *
 * Same read protocol as fsdisk plus create:
 *   req >= 0 : cat file id  -> reply=len; page[0..]=data; page[1024..]=name
 *   req -2   : ls           -> reply=count; page[i*40..]=name[32]+len
 *   req -3   : mount        -> page[0..]="easyfs", reply=1
 *   req -4   : create begin -> page[0..32]=name, page[32..40]=len(u64)
 *                              reply = new file id; page[40..]=data sector
 *   req -5   : write data   -> whole page is the file's bytes; writes to the
 *                              last-created file's data sector; reply=0
 *   req -1   : stop
 *
 * On create it appends a table entry in memory and flushes the updated
 * superblock (sector 0) to disk; write -5 flushes the data sector.
 *
 * Cap slots (0=clock): 1=Block(READ|WRITE), 2=page, 3=ep50 RECV, 4=ep51 SEND. */

#define SYS_LOG 1
#define SYS_EXIT 2
#define SYS_SEND 10
#define SYS_RECV 11
#define SYS_SHARED_MAP 24

#define PAGE_SLOT 1
#define DRV_REQ 60
#define DRV_REP 61
#define REQ_EP 50
#define REP_EP 51
/* flush_super writes ONLY sector 0 (512 B), so the table must fit one sector:
 * TABLE_OFF(16) + MAX_FILES*64 <= 512  =>  MAX_FILES <= 7. */
#define MAX_FILES 7
#define NAME_OFF 1024
#define DIR_ENTRY 40       /* IPC ls entry: name[32] + length(u64) */
#define SECSIZE 512
/* easyfs v3 on-disk entry geometry (must match tools/mkfs.py / easyfs_rs). */
#define NAME_FIELD 48
#define DSEC_OFF   48
#define LEN_OFF    56
#define ENTRY      64
#define TABLE_OFF  16
#define DIR_BIT    (1UL << 63)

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
static inline long sc4(long n, long a, long b, long c, long d) {
    long r;
    register long r10 __asm__("r10") = d;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "memory", "rcx", "r11");
    return r;
}
static void sys_log(long t) { sc1(SYS_LOG, t); }
static void sys_exit(void) { sc1(SYS_EXIT, 0); for (;;) {} }

/* Ring-3 blk driver IPC helpers (page = 8 slots of 512B). */
static long drv_read(unsigned long sector, unsigned long slot) {
    sc3(SYS_SEND, DRV_REQ, (long)(sector * 8 + slot), -1);
    return sc1(SYS_RECV, DRV_REP);
}
static long drv_write(unsigned long sector, unsigned long slot) {
    long code = (long)(sector * 8 + slot);
    sc3(SYS_SEND, DRV_REQ, -code - 2, -1);
    return sc1(SYS_RECV, DRV_REP);
}

static unsigned long rd64(const unsigned char *p) {
    unsigned long v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
static void wr64(unsigned char *p, unsigned long v) {
    for (int i = 0; i < 8; i++) { p[i] = (unsigned char)(v & 0xff); v >>= 8; }
}

struct entry { unsigned long data_sector, length; char name[NAME_FIELD]; };

static struct entry ents[MAX_FILES];
static unsigned long count;

/* Build the superblock into the page and write it to sector 0. */
static long flush_super(volatile unsigned char *page) {
    for (int i = 0; i < SECSIZE; i++) page[i] = 0;
    page[0]='E';page[1]='A';page[2]='S';page[3]='Y';page[4]='F';page[5]='S';page[6]='0';page[7]='3';
    wr64((unsigned char*)(page + 8), count);
    for (unsigned long i = 0; i < count; i++) {
        unsigned char *e = (unsigned char*)(page + TABLE_OFF + i*ENTRY);
        for (int k = 0; k < NAME_FIELD; k++) e[k] = (unsigned char)ents[i].name[k];
        wr64(e + DSEC_OFF, ents[i].data_sector);
        wr64(e + LEN_OFF, ents[i].length);
    }
    return drv_write(0, 0);   /* flush superblock (page slot 0) to sector 0 */
}

long _start(void) {
    sys_log(0xA001);                         /* FS_WR_UP */
    long va = sc1(SYS_SHARED_MAP, PAGE_SLOT);
    if (va <= 0) { sys_log(0xABAD); sys_exit(); }
    volatile unsigned char *page = (volatile unsigned char *)va;

    long rc = drv_read(0, 0);
    if (rc != 0) { sys_log(0xABAD); sys_exit(); }
    if (!(page[0]=='E'&&page[1]=='A'&&page[2]=='S'&&page[3]=='Y'&&
          page[4]=='F'&&page[5]=='S'&&page[6]=='0'&&page[7]=='3')) { sys_log(0xABAD); sys_exit(); }
    count = rd64((const unsigned char*)(page + 8));
    if (count > MAX_FILES) count = MAX_FILES;
    for (unsigned long i = 0; i < count; i++) {
        const unsigned char *e = (const unsigned char*)(page + TABLE_OFF + i*ENTRY);
        ents[i].data_sector = rd64(e + DSEC_OFF);
        ents[i].length = rd64(e + LEN_OFF);
        for (int k = 0; k < NAME_FIELD; k++) ents[i].name[k] = (char)e[k];
    }
    sys_log(0xA002);                         /* FS_WR_PARSED */
    sys_log(0xA100 + (long)count);

    long last_new = -1;
    for (;;) {
        long req = sc1(SYS_RECV, REQ_EP);
        if (req == -1) break;
        if (req == -2) {                     /* ls */
            for (unsigned long i = 0; i < count; i++) {
                unsigned char *d = (unsigned char*)(page + i*DIR_ENTRY);
                for (int k = 0; k < 32; k++) d[k] = (unsigned char)ents[i].name[k];
                wr64(d + 32, ents[i].length);
            }
            sc3(SYS_SEND, REP_EP, (long)count, -1);
            continue;
        }
        if (req == -3) {                     /* mount */
            const char *nm = "easyfs";
            int k = 0; for (; nm[k]; k++) page[k] = (unsigned char)nm[k];
            page[k] = 0; wr64((unsigned char*)(page + 16), count);
            sc3(SYS_SEND, REP_EP, 1, -1);
            continue;
        }
        if (req == -4) {                     /* create begin */
            if (count >= MAX_FILES) { sc3(SYS_SEND, REP_EP, 0, -1); continue; }
            struct entry *e = &ents[count];
            for (int k = 0; k < NAME_FIELD; k++) e->name[k] = 0;
            /* create protocol: name is page[0..32], length at page[32..40]. */
            for (int k = 0; k < 32; k++) {
                e->name[k] = (char)page[k];
                if (!page[k]) break;
            }
            e->length = rd64((const unsigned char*)(page + 32));
            /* allocate a data sector past every existing FILE's data (dirs use none) */
            unsigned long cursor = 1;
            for (unsigned long j = 0; j < count; j++) {
                if (ents[j].length & DIR_BIT) continue;
                unsigned long ns = (ents[j].length + SECSIZE - 1) / SECSIZE;
                if (ns == 0) ns = 1;
                unsigned long endj = ents[j].data_sector + ns;
                if (endj > cursor) cursor = endj;
            }
            e->data_sector = cursor;
            long id = (long)count;
            count++;
            /* write the updated superblock back */
            if (flush_super(page) != 0) { sc3(SYS_SEND, REP_EP, 0, -1); continue; }
            last_new = id;
            /* reply id, and put data_sector at page[40] for the client */
            wr64((unsigned char*)(page + 40), e->data_sector);
            sc3(SYS_SEND, REP_EP, id + 1, -1); /* id+1 so 0 means error */
            continue;
        }
        if (req == -5) {                     /* write data: page slot 0 -> data sector */
            if (last_new < 0) { sc3(SYS_SEND, REP_EP, 1, -1); continue; }
            long r = drv_write(ents[last_new].data_sector, 0);
            sc3(SYS_SEND, REP_EP, r, -1);
            continue;
        }
        if (req < 0 || (unsigned long)req >= count) { sc3(SYS_SEND, REP_EP, 0, -1); continue; }
        /* cat: read the file's sectors into the page (multi-sector, driver IPC). */
        {
            unsigned long len = ents[req].length;
            unsigned long sec = ents[req].data_sector;
            unsigned long nsec = (len + SECSIZE - 1) / SECSIZE;
            if (nsec > 8) nsec = 8;             /* page holds 8 sectors (4096B) */
            long bad = 0;
            for (unsigned long s = 0; s < nsec; s++) {
                long r = drv_read(sec + s, s);   /* sector -> page slot s */
                if (r != 0) { bad = 1; break; }
            }
            if (bad) { sc3(SYS_SEND, REP_EP, 0, -1); continue; }
            sc3(SYS_SEND, REP_EP, (long)len, -1);
        }
    }
    sc3(SYS_SEND, DRV_REQ, -1, -1);          /* stop the blk driver */
    sys_log(0xA003);                         /* FS_WR_DONE */
    sys_exit();
    return 0;
}
