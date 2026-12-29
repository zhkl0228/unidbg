package com.github.unidbg.ios;

@SuppressWarnings("unused")
public interface DarwinSyscall {

    int MACH_MSG_SUCCESS = 0x00000000;
    int MACH_MSG_VM_SPACE = 0x00001000; /* No room in VM address space for out-of-line memory. */

    int MACH_SEND_MSG = 0x00000001;
    int MACH_RCV_MSG = 0x00000002;

    int MACH_MSG_PORT_DESCRIPTOR = 0;
    int MACH_MSG_OOL_DESCRIPTOR = 1;
    int MACH_MSGH_BITS_COMPLEX = 0x80000000;	/* message is complex */

    int TASK_BOOTSTRAP_PORT = 4;
    int TASK_DEBUG_CONTROL_PORT = 10; // where a debugger tells which log messages it wants, which there is none of

    int HOST_PRIORITY_INFO = 5; /* priority information */

    int NOTIFY_STATUS_OK = 0;

    int LAUNCHD_PID = 1; // the parent of every application

    int MAXCOMLEN = 16; /* max command name remembered */

    int SIGBUS	= 10;	/* bus error */

    int CTL_UNSPEC = 0; /* unused */
    int CTL_KERN = 1; /* "high kernel": proc, limits */
    int CTL_NET =	4;		/* network, see socket.h */
    int CTL_HW = 6; /* generic cpu/io */
    int CTL_MACHDEP =	7;		/* machine dependent */

    int NET_RT_IFLIST =		3;	/* survey interface list */
    int RTM_IFINFO =	0xe;	/* iface going up/down etc. */
    int RTM_NEWADDR =      0xc;    /* address being added to iface */

    int SYSCTL_NAME2OID = 3; /* below CTL_UNSPEC: the number of the name that is given to it */
    int SYSCTL_PROC_NATIVE = 101;

    int KERN_OSTYPE	   = 1;	/* string: system version */
    int KERN_OSRELEASE = 2; /* string: system release */
    int KERN_VERSION =	 	 4;	/* string: compile time info */
    int KERN_ARGMAX = 8; /* int: max arguments to exec */
    int KERN_HOSTNAME = 10; /* string: hostname */
    int KERN_PROC = 14; /* struct: process entries */
    int KERN_BOOTTIME =		21;	/* struct: time kernel was booted */
    int KERN_MAXFILESPERPROC = 29; /* int: max open files per proc */
    int KERN_USRSTACK32 = 35; /* int: address of USRSTACK */
    int KERN_PROCARGS2 = 49;
    int KERN_USRSTACK64 = 59;/* LP64 user stack query */
    int KERN_OSVERSION = 65; /* for build number i.e. 9A127 */
    int KERN_OSPRODUCTVERSION = 138; /* found by its name only: the kernel gives it a number when it starts */

    int HW_MACHINE	 = 1;		/* string: machine class */
    int HW_MODEL =	 2;		/* string: specific machine model */
    int HW_NCPU = 3; /* int: number of cpus */
    int HW_PAGESIZE = 7; /* int: software page size */
    int HW_CPU_FREQ =	15; /* int: CPU Frequency */
    int HW_CACHELINE =	16;		/* int: Cache Line Size in Bytes */
    int HW_L1ICACHESIZE =	17;		/* int: L1 I Cache Size in Bytes */
    int HW_L1DCACHESIZE =	18;		/* int: L1 D Cache Size in Bytes */
    int HW_L2SETTINGS =	19;		/* int: L2 Cache Settings */
    int HW_L2CACHESIZE =	20;		/* int: L2 Cache Size in Bytes */
    int HW_L3SETTINGS =	21;		/* int: L3 Cache Settings */
    int HW_L3CACHESIZE =    22;		/* int: L3 Cache Size in Bytes */
    int HW_TB_FREQ =	23;		/* int: Bus Frequency */
    int HW_MEMSIZE =	24;		/* uint64_t: physical ram size */
    int HW_AVAILCPU = 25;		/* int: number of available CPUs */
    int HW_OPTIONAL = 102;
    int HW_CPU_TYPE = 105;
    int HW_CPU_SUBTYPE = 106;
    int HW_CPU_FAMILY = 108;
    int HW_CPU_SUB_FAMILY = 112;
    int HW_CPU_MAX = 0x8000;

    String HW_OPTIONAL_PREFIX = "hw.optional.";

    int KERN_PROC_PID = 1; /* by process id */

    int P_LP64 = 0x4; /* process is LP64 */
    int P_EXEC = 0x4000; /* process called exec */

    int CPU_TYPE_ARM = 12;
    int CPU_SUBTYPE_ARM_V7 = 9;

    int CPUSUBFAMILY_ARM_HC_HD = 5;

    String CPU_BRAND = "Apple processor";
    int CPU_BRAND_STRING = 100;
    int VIRTUAL_ADDRESS_SIZE = 106;

    int CPU_TYPE_ARM64 = 0x100000c;
    int CPU_SUBTYPE_ARM64_ALL = 0;

    int STATIC_PORT = 0x88;

    // where they differ from those of Linux in UnixEmulator
    int ENXIO = 6; /* Device not configured */
    int ENOTSUP = 45; /* Operation not supported */
    int EADDRINUSE = 48; /* Address already in use */
    int ETIMEDOUT = 60; /* Operation timed out */
    int ECONNREFUSED = 61; /* Connection refused */
    int ENOSYS = 78; /* Function not implemented */
    int EBADEXEC = 85; /* Bad executable (or shared library) */
    int EOPNOTSUPP = 102; /* Operation not supported on socket */

}
