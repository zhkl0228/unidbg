package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * host_basic_info
 */
public class HostBasicInfo extends UnidbgStructure {

    public HostBasicInfo(Pointer p) {
        super(p);
    }

    public int max_cpus;
    public int avail_cpus;
    public int memory_size;
    public int cpu_type;
    public int cpu_subtype;
    public int cpu_threadtype;
    public int physical_cpu;
    public int physical_cpu_max;
    public int logical_cpu;
    public int logical_cpu_max;
    public long max_mem;

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("max_cpus", "avail_cpus", "memory_size", "cpu_type", "cpu_subtype", "cpu_threadtype",
                "physical_cpu", "physical_cpu_max", "logical_cpu", "logical_cpu_max", "max_mem");
    }

}
