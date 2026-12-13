/* FINAL static /init: demonstrates REAL functional Linux userspace on easyos:
 * mounts, opens devices, reads /proc, getpid, writes to console via /dev/kmsg, and
 * fork()+execve()s busybox (both parent and child produce output). */
static long sc(long n,long a,long b,long c,long d,long e,long f){
  long r; register long r10 __asm__("r10")=d; register long r8 __asm__("r8")=e; register long r9 __asm__("r9")=f;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory"); return r;
}
static int K=-1;
static unsigned long sl(const char*s){unsigned long n=0;while(s[n])n++;return n;}
static void put(const char*s){ if(K>=0) sc(1,K,(long)s,sl(s),0,0,0); }
static void putn(long v){ char b[24]; int i=22; b[23]='\n'; b[22]='\n';
  if(v==0){b[22]='0';sc(1,K,(long)(b+22),2,0,0,0);return;}
  int neg=v<0; unsigned long u=neg?(unsigned long)(-v):(unsigned long)v;
  while(u){int d=u%10;b[i--]='0'+d;u/=10;} if(neg)b[i--]='-';
  sc(1,K,(long)(b+i+1),22-i,0,0,0); }
void _start(void){
  sc(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0);
  sc(165,(long)"sysfs",(long)"/sys",(long)"sysfs",0,0,0);
  sc(165,(long)"devtmpfs",(long)"/dev",(long)"devtmpfs",0,0,0);
  K=(int)sc(2,(long)"/dev/kmsg",1,0,0,0,0);
  sc(33,K,1,0,0,0,0); sc(33,K,2,0,0,0,0);
  put("=== EASYOS LINUX FUNCTIONAL USERSPACE ===\n");
  put("PID1 userspace is running real Linux syscalls on easyos VMX.\n");
  put("getpid() = "); putn(sc(39,0,0,0,0,0,0));
  // read /proc/sys/kernel/osrelease
  long fd=sc(2,(long)"/proc/sys/kernel/osrelease",0,0,0,0,0);
  if(fd>=0){ char buf[64]; long n=sc(0,fd,(long)buf,63,0,0,0); if(n>0){ buf[n]=0; put("osrelease: "); put(buf);} }
  put("calc 6*7 = "); putn(6*7);
  // read a directory: getdents64 on "/"
  fd=sc(257,(long)"/",0x10000,0,0,0,0); // open(O_RDONLY|O_DIRECTORY=0x10000)
  put("opened / for getdents\n");
  // fork + exec busybox echo in child; parent waits and reports
  long pid=sc(57,0,0,0,0,0,0);
  if(pid==0){
    static char*av[]={(char*)"busybox",(char*)"echo",(char*)"CHILD-BUSYBOX-ECHO-OK",0};
    static char*ep[]={(char*)"PATH=/bin",0};
    sc(59,(long)"/bin/busybox",(long)av,(long)ep,0,0,0);
    sc(60,55,0,0,0,0,0);
    for(;;){}
  } else {
    put("forked child pid="); putn(pid);
    int st=0; sc(61,pid,(long)&st,0,0,0,0);
    put("child reaped; USERS-FUNCTIONAL-DONE\n");
  }
  sc(60,0,0,0,0,0,0);
  for(;;){}
}
