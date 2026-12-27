package com.github.unidbg.ios.struct.sysctl;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.List;

public class TaskDyldInfo extends UnidbgStructure {

    private static final Logger log = LoggerFactory.getLogger(TaskDyldInfo.class);

    private static final int TASK_DYLD_ALL_IMAGE_INFO_32 = 0; /* format value */
    private static final int TASK_DYLD_ALL_IMAGE_INFO_64 = 1; /* format value */

    public TaskDyldInfo(Pointer p) {
        super(p);
        setAlignType(Structure.ALIGN_NONE);
    }

    public void allocateAllImage(Emulator<?> emulator) {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("task_info TASK_DYLD_INFO called from %s%n", emulator.getContext().getLRPointer());
        }
        if (log.isTraceEnabled()) {
            emulator.attach().debug("TASK_DYLD_INFO");
        }

        this.all_image_info_addr = ((MachOLoader) emulator.getMemory()).updateAllImageInfos().peer;
        this.all_image_info_size = UnidbgStructure.calculateSize(emulator.is64Bit() ? DyldAllImageInfos64.class : DyldAllImageInfos32.class);
        this.all_image_info_format = emulator.is64Bit() ? TASK_DYLD_ALL_IMAGE_INFO_64 : TASK_DYLD_ALL_IMAGE_INFO_32;
    }

    public long all_image_info_addr;
    public long all_image_info_size;
    public int all_image_info_format;

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("all_image_info_addr", "all_image_info_size", "all_image_info_format");
    }
}
