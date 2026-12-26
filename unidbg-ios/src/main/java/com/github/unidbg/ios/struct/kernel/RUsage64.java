package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.unix.struct.TimeVal64;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

public class RUsage64 extends UnidbgStructure {

    public TimeVal64 ru_utime; /* user time used */
    public TimeVal64 ru_stime; /* system time used */
    public long ru_maxrss;          /* max resident set size */
    public long ru_ixrss;           /* integral shared text memory size */
    public long ru_idrss;           /* integral unshared data size */
    public long ru_isrss;           /* integral unshared stack size */
    public long ru_minflt;          /* page reclaims */
    public long ru_majflt;          /* page faults */
    public long ru_nswap;           /* swaps */
    public long ru_inblock;         /* block input operations */
    public long ru_oublock;         /* block output operations */
    public long ru_msgsnd;          /* messages sent */
    public long ru_msgrcv;          /* messages received */
    public long ru_nsignals;        /* signals received */
    public long ru_nvcsw;           /* voluntary context switches */
    public long ru_nivcsw;          /* involuntary context switches */

    public RUsage64(Pointer p) {
        super(p);
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("ru_utime", "ru_stime", "ru_maxrss", "ru_ixrss", "ru_idrss", "ru_isrss",
                "ru_minflt", "ru_majflt", "ru_nswap", "ru_inblock", "ru_oublock",
                "ru_msgsnd", "ru_msgrcv", "ru_nsignals", "ru_nvcsw", "ru_nivcsw");
    }
}
