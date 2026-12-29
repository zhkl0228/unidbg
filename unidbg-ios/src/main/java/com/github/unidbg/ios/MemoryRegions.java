package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.file.ios.FileStatus;
import com.github.unidbg.memory.MemoryMap;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * What the kernel tells of the memory of the process, region by region: with vm_region, vm_region_recurse and proc_info. The
 * values are those that macOS 27 gave for the same kinds of memory. How many pages of a region there are is not known here.
 */
final class MemoryRegions {

    static final int REGION_INFO_SIZE = 96; // struct proc_regioninfo
    static final int REGION_WITH_PATH_INFO_SIZE = REGION_INFO_SIZE + 152 + 1024; // with struct vnode_info and the path

    private static final int VREG = 1;
    private static final int LIBRARY_MODE = 0x81ed; // a file that all can run

    private static final int VM_INHERIT_SHARE = 0, VM_INHERIT_COPY = 1;
    private static final int SM_COW = 1, SM_PRIVATE = 2, SM_EMPTY = 3, SM_SHARED = 4;

    private final Emulator<?> emulator;

    MemoryRegions(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    /**
     * @return the region that has the address, or the next one behind it, null when there is none
     */
    MemoryMap find(long address) {
        return find(address, false);
    }

    /**
     * @return sorted by their addresses
     */
    private List<MemoryMap> getRegions() {
        return ((MachOLoader) emulator.getMemory()).getLayout();
    }

    private MemoryMap find(long address, boolean ofFile) {
        return getRegions().stream().filter(map -> address < map.base + map.size && (!ofFile || getFile(map) != null)).findFirst().orElse(null);
    }

    /**
     * The file of a region.
     */
    private static final class RegionFile {

        private final String path;
        private final long offset;
        private final int device;
        private final long number;
        private final int mode;
        private final long size;

        private RegionFile(String path, long offset, int device, long number, int mode, long size) {
            this.path = path;
            this.offset = offset;
            this.device = device;
            this.number = number;
            this.mode = mode;
            this.size = size;
        }
    }

    /**
     * @return null when it has none. The dyld shared cache has none either, as on a device.
     */
    private RegionFile getFile(MemoryMap map) {
        FileStatus status = map.file == null ? null : ((SharedMapping) map.file).getStatus(emulator);
        if (status != null) {
            return new RegionFile(map.file.getPath(), map.offset, status.st_dev, status.st_ino, status.st_mode, status.st_size);
        }
        MachOLoader loader = (MachOLoader) emulator.getMemory();
        Module module = loader.isInSharedCache(map.base) ? null : loader.findModuleByAddress(map.base);
        if (module == null || module.isVirtual()) {
            return null;
        }
        MachOModule image = (MachOModule) module;
        for (Segment segment : image.segments) {
            long delta = map.base - image.slide - segment.vmAddr;
            if (delta >= 0 && delta < segment.fileSize) {
                return new RegionFile(image.getPath(), segment.fileOffset + delta, DarwinVolume.of(image.getPath()).getDevice(), 0, LIBRARY_MODE, image.getLibraryFile().getFileSize());
            }
        }
        return null;
    }

    long getOffset(MemoryMap map) {
        RegionFile file = getFile(map);
        return file == null ? 0 : file.offset;
    }

    int getMaxProtection(MemoryMap map) {
        if (isLibrary(map)) {
            return map.prot;
        }
        return map.file == null ? UnicornConst.UC_PROT_ALL : ((SharedMapping) map.file).getMaxProtection();
    }

    /**
     * @return what is allowed at most in all of the memory
     */
    int getMaxProtection(long address, long size) {
        return getRegions().stream().filter(map -> map.base < address + size && address < map.base + map.size).mapToInt(this::getMaxProtection).reduce(UnicornConst.UC_PROT_ALL, (a, b) -> a & b);
    }

    private boolean isLibrary(MemoryMap map) {
        return emulator.getMemory().findModuleByAddress(map.base) != null;
    }

    int getInheritance(MemoryMap map) {
        return map.shared ? VM_INHERIT_SHARE : VM_INHERIT_COPY;
    }

    int getShareMode(MemoryMap map) {
        if (map.reserved) {
            return SM_EMPTY;
        }
        if (map.shared && map.file != null && ((SharedMapping) map.file).getStatus(emulator) != null) {
            return SM_SHARED;
        }
        return map.isWritable() || getFile(map) == null ? SM_PRIVATE : SM_COW;
    }

    private static final int VM_REGION_SUBMAP_SHORT_INFO_COUNT_64 = 12, VM_REGION_SUBMAP_INFO_V0_COUNT_64 = 16; // int32_t of them

    /**
     * @param count how many int32_t there is room for
     * @return struct vm_region_submap_info_64 or, when there is no room for that, struct vm_region_submap_short_info_64
     */
    byte[] getSubmapInfo(MemoryMap map, int count) {
        boolean isShort = count < VM_REGION_SUBMAP_INFO_V0_COUNT_64;
        ByteBuffer info = ByteBuffer.allocate((isShort ? VM_REGION_SUBMAP_SHORT_INFO_COUNT_64 : VM_REGION_SUBMAP_INFO_V0_COUNT_64) * 4).order(ByteOrder.LITTLE_ENDIAN);
        info.putInt(map.prot).putInt(getMaxProtection(map)).putInt(getInheritance(map)).putLong(getOffset(map));
        info.putInt(0); // user_tag
        if (!isShort) {
            info.putInt(0).putInt(0).putInt(0).putInt(0); // the pages there are
        }
        info.putInt(1).putShort((short) 0).put((byte) 0).put((byte) getShareMode(map));
        info.putInt(0); // is_submap: the regions of the dyld shared cache are not in a map of their own here
        return info.array();
    }

    private void putRegion(ByteBuffer info, MemoryMap map, RegionFile file, int shareMode) {
        info.putInt(map.prot).putInt(getMaxProtection(map)).putInt(getInheritance(map)).putInt(0);
        info.putLong(file == null ? 0 : file.offset);
        info.putInt(60, shareMode);
        info.putLong(80, map.base).putLong(88, map.size);
    }

    /**
     * @return struct proc_regioninfo of the region at the address, or of the next one, null when there is none
     */
    byte[] getRegionInfo(long address) {
        MemoryMap map = find(address);
        if (map == null) {
            return null;
        }
        ByteBuffer info = ByteBuffer.allocate(REGION_INFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        putRegion(info, map, getFile(map), getShareMode(map));
        return info.array();
    }

    /**
     * @param ofFile whether to leave out the regions without a file, for which there is less to tell otherwise
     * @return struct proc_regionwithpathinfo
     */
    byte[] getRegionInfoWithPath(long address, boolean ofFile) {
        MemoryMap map = find(address, ofFile);
        if (map == null) {
            return null;
        }
        ByteBuffer info = ByteBuffer.allocate(REGION_WITH_PATH_INFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        RegionFile file = getFile(map);
        putRegion(info, map, file, ofFile ? 0 : getShareMode(map));
        if (file != null) {
            info.position(REGION_INFO_SIZE);
            info.putInt(file.device).putShort((short) file.mode).putShort((short) 1).putLong(file.number); // with one name
            info.putLong(REGION_INFO_SIZE + 88, file.size);
            info.putInt(REGION_INFO_SIZE + 136, VREG);
            info.putInt(REGION_INFO_SIZE + 144, file.device); // vi_fsid
            info.position(REGION_INFO_SIZE + 152);
            info.put(file.path.getBytes(StandardCharsets.UTF_8));
        }
        return info.array();
    }

}
