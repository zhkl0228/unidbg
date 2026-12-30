package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.struct.sysctl.DyldAllImageInfos64;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListFormatException;
import com.dd.plist.PropertyListParser;
import com.sun.jna.Pointer;
import io.kaitai.MachO;
import io.kaitai.struct.ByteBufferKaitaiStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xml.sax.SAXException;
import unicorn.UnicornConst;

import javax.xml.parsers.ParserConfigurationException;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.text.ParseException;
import java.util.*;
import java.util.function.Predicate;

/**
 * Has the libraries of the system from the dyld shared cache of a device, in place of those of iOS 7.1.
 */
final class SharedCacheLoader extends MachOLoader {

    private static final Logger log = LoggerFactory.getLogger(SharedCacheLoader.class);

    final DyldSharedCache cache;
    private final SystemVersion version;

    SharedCacheLoader(Emulator<DarwinFileIO> emulator, UnixSyscallHandler<DarwinFileIO> syscallHandler, String[] envs, File firmware) throws IOException {
        this(emulator, syscallHandler, envs, firmware, readSystemVersion(firmware));
    }

    private SharedCacheLoader(Emulator<DarwinFileIO> emulator, UnixSyscallHandler<DarwinFileIO> syscallHandler, String[] envs, File firmware, String systemVersion) throws IOException {
        super(emulator, syscallHandler, addDefaults(envs, new SystemVersion(systemVersion)), firmware);
        this.cache = DyldSharedCache.find(firmware);
        this.version = new SystemVersion(systemVersion);
        if (isHostSystem() && !HostSystem.isSupported(version)) {
            throw new UnsupportedOperationException("The libraries of macOS " + systemVersion);
        }
        setSystemVersion(systemVersion);

        for (DyldSharedCache.Mapping mapping : cache.mappings) {
            mapFile(mapping.address, mapping.size, mapping.prot, mapping.file, mapping.offset, mapping);
        }
        DarwinSyscallHandler handler = (DarwinSyscallHandler) syscallHandler;
        handler.setSandboxed(!isHostSystem()); // until there is a program that is to have one
        handler.startServices(emulator);
    }

    private boolean systemInitialized;

    /**
     * dyld 4 calls the initializer of libSystem before those of the libraries that it has below it, which use what it sets up.
     */
    @Override
    void initialize(MachOModule module) {
        if (version.major >= 15 && !systemInitialized) {
            systemInitialized = true;
            initializeAlone((MachOModule) findModule("libSystem.B.dylib"));
        }
        super.initialize(module);
    }

    /**
     * @param which DyldSharedCache.Mapping::isConstantData or ::isProtectedData
     */
    void setWritable(Predicate<DyldSharedCache.Mapping> which, boolean writable) {
        cache.mappings.stream().filter(which).forEach(mapping ->
                mprotect(mapping.address, mapping.size, writable ? mapping.prot | UnicornConst.UC_PROT_WRITE : mapping.prot));
    }

    Dyld createDyld(SvcMemory svcMemory) {
        return version.major < 15 ? new SharedCacheDyld(this, svcMemory) : new SharedCacheDyld4(this, svcMemory);
    }

    @Override
    public boolean isUsingFirmware() {
        return true;
    }

    /**
     * As osfmk/arm/cpu_capabilities.h of xnu-4903 describes the page. There is nothing about the time in it, so the libraries ask the
     * kernel for that.
     */
    @Override
    void mapCommPage() {
        long address;
        if (version.major < 11) {
            address = version.major < 10 ? COMM_PAGE : COMM_PAGE_10;
            backend.mem_map(address, emulator.getPageSize(), UnicornConst.UC_PROT_READ); // no memory of the process, which has lower addresses
        } else {
            address = COMM_PAGE_11;
            mapMemory(address, emulator.getPageSize(), UnicornConst.UC_PROT_READ);
        }
        ByteBuffer page = ByteBuffer.allocate(0x180).order(ByteOrder.LITTLE_ENDIAN);
        page.putShort(0x1e, (short) 3); // _COMM_PAGE_THIS_VERSION
        page.putInt(0x20, CPU_CAPABILITIES);
        byte pageShift = (byte) Integer.numberOfTrailingZeros(emulator.getPageSize());
        page.put(0x24, pageShift).put(0x25, pageShift).putShort(0x26, (short) 64); // the size of a line of the cache
        page.putInt(0x2c, 1); // for how long a mutex spins
        if (version.major >= 17) {
            page.put(0x2f, (byte) 1); // one cluster of CPUs, all of which belong to that with the number 0
        }
        page.put(0x34, (byte) 1).put(0x35, (byte) 1).put(0x36, (byte) 1).put(0x37, pageShift); // one CPU
        page.putLong(0x38, MEMORY_SIZE);
        page.putInt(0x80, CPU_FAMILY);
        backend.mem_write(address, page.array());
        if (version.major >= 16) {
            mapMemory(COMM_PAGE_CONSTANT, emulator.getPageSize(), UnicornConst.UC_PROT_READ);
            ByteBuffer constants = ByteBuffer.allocate(0x88); // the last one is 0, as nobody debugs the kernel
            constants.put(0x24, pageShift).put(0x25, pageShift).put(0x37, pageShift);
            backend.mem_write(COMM_PAGE_CONSTANT, constants.array());
        }
    }

    private static final long COMM_PAGE_10 = 0xfffffff0001fc000L; // among the addresses of the kernel as well
    private static final long COMM_PAGE_11 = 0xfffffc000L; // since iOS 11
    private static final long COMM_PAGE_CONSTANT = 0xfffff4000L; // since iOS 16 for what the kernel does not write to again
    /** Those of an A7: kHasARMv8Crypto, one CPU, kUP, kHasFMA, kHasEvent, kHasVfp, kHasNeonHPFP, kHasNeon, kFastThreadLocalStorage, kCache64. */
    private static final int CPU_CAPABILITIES = 0x1000000 | 1 << 16 | 0x8000 | 0x2000 | 0x1000 | 0x400 | 0x200 | 0x100 | 0x80 | 0x20;
    private static final int CPU_FAMILY = 0x37a09642;
    private static final long MEMORY_SIZE = 1048203264; // hw.memsize

    @Override
    int getLibraryVersion() {
        return version.major;
    }

    @Override
    int getPlatform() {
        return isHostSystem() ? Dyld64.PLATFORM_MACOS : Dyld64.PLATFORM_IOS;
    }

    /**
     * @return the addresses of what a library of the cache does not export
     */
    Map<String, Long> getLocalSymbols(String path) {
        try {
            return cache.getLocalSymbols(cache.getImage(path));
        } catch (IOException e) {
            throw new UncheckedIOException("Read the symbols of " + path, e);
        }
    }

    private ObjcOptimizations objcOptimizations;

    /**
     * @return what it has prepared for the libobjc in it
     */
    ObjcOptimizations getObjcOptimizations() {
        if (objcOptimizations == null) {
            objcOptimizations = createObjcOptimizations();
        }
        return objcOptimizations;
    }

    private ObjcOptimizations createObjcOptimizations() {
        if (cache.hasObjcOptimizations()) {
            return ObjcOptimizations.ofCache(emulator, cache);
        }
        MachOModule module = (MachOModule) findModule("libobjc.A.dylib");
        return ObjcOptimizations.ofLibrary(emulator, cache, Objects.requireNonNull(module).objcSections.get("__objc_opt_ro").addr());
    }

    /**
     * @return the version of iOS that its images are of, as Mach-O files have it
     */
    int getCacheVersion() {
        return cache.getSystemVersion();
    }

    long getCacheAddress() {
        return cache.mappings.get(0).address;
    }

    String getCachePath() {
        return cache.path;
    }

    byte[] getCacheUUID() {
        return cache.getUUID();
    }

    @Override
    void describeSharedCache(DyldAllImageInfos64 infos) {
        infos.version = 17;
        infos.platform = getPlatform();
        infos.sharedCacheUUID = getCacheUUID();
        infos.sharedCacheBaseAddress = getCacheAddress();
    }

    @Override
    boolean isInSharedCache(long address) {
        return !cache.isOutside(address);
    }

    boolean isImmutable(long begin, long end) {
        return cache.isImmutable(begin, end);
    }

    long getCacheSize() {
        DyldSharedCache.Mapping last = cache.mappings.get(cache.mappings.size() - 1);
        return last.address + last.size - getCacheAddress();
    }

    Emulator<?> getEmulator() {
        return emulator;
    }

    /**
     * SystemConfiguration has the network looked at by configd up to iOS 8. It can do so itself, but without configd the first
     * SCNetworkReachabilityGetFlags for a name fails.
     */
    private static String[] addDefaults(String[] envs, SystemVersion version) {
        if (version.major >= 9) {
            return envs;
        }
        String[] all = Arrays.copyOf(envs, envs.length + 1);
        all[envs.length] = "REACH_SERVER_BYPASS=1";
        return all;
    }

    static String readSystemVersion(File firmware) throws IOException {
        try {
            NSDictionary plist = (NSDictionary) PropertyListParser.parse(new File(firmware, DarwinResolver.SYSTEM_VERSION));
            return plist.get("ProductVersion").toString();
        } catch (PropertyListFormatException | ParseException | ParserConfigurationException | SAXException e) {
            throw new IOException("read " + DarwinResolver.SYSTEM_VERSION + " of " + firmware, e);
        }
    }

    /**
     * CoreFoundation of iOS has made an array of the arguments when it was initialized, which is where Foundation has them from.
     */
    @Override
    void setArguments(ProgramArguments arguments) {
        super.setArguments(arguments);
        Module coreFoundation = findModule("CoreFoundation");
        if (coreFoundation == null || isHostSystem()) {
            return;
        }
        UnidbgPointer callbacks = UnidbgPointer.pointer(emulator, coreFoundation.findSymbolByName("_kCFTypeArrayCallBacks", false).getAddress());
        long array = coreFoundation.callFunction(emulator, "_CFArrayCreateMutable", 0, 0, callbacks).longValue();
        for (int i = 0; i < arguments.argc; i++) {
            Pointer argument = arguments.argv.getPointer((long) i * emulator.getPointerSize());
            Number string = coreFoundation.callFunction(emulator, "_CFStringCreateWithFileSystemRepresentation", 0, argument);
            coreFoundation.callFunction(emulator, "_CFArrayAppendValue", array, string.longValue());
        }
        Objects.requireNonNull(UnidbgPointer.pointer(emulator, coreFoundation.findSymbolByName("___CFArgStuff", false).getAddress())).setLong(0, array);
    }

    @Override
    LibraryFile findSystemLibrary(String path) {
        LibraryFile library = findLibrary(path);
        // iOS 10 and 11 have a version in the path of IOKit
        return library != null || isHostSystem() ? library : findLibrary(DarwinResolver.removeVersion(path));
    }

    private LibraryFile findLibrary(String path) {
        LibraryFile image = cache.getImage(path);
        if (image != null) {
            return image;
        }
        File file = findFirmwareFile(path);
        return file != null && file.isFile() ? new FirmwareLibrary(file, path) : super.findSystemLibrary(path);
    }

    /**
     * One of the few libraries that the cache does not have, as the one with the methods that libobjc of iOS 12 makes of blocks.
     */
    private static final class FirmwareLibrary extends MachOLibraryFile {

        private final String path;

        FirmwareLibrary(File file, String path) {
            super(file);
            this.path = path;
        }

        @Override
        public String getPath() {
            return path;
        }
    }

    @Override
    MachOModule loadInternalPhase(LibraryFile libraryFile, boolean loadNeeded, boolean checkBootstrap, Collection<RunPath> parentRunPaths) {
        if (libraryFile instanceof SharedCacheImage) {
            try {
                return loadImage((SharedCacheImage) libraryFile, loadNeeded);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return super.loadInternalPhase(libraryFile, loadNeeded, checkBootstrap, parentRunPaths);
    }

    /**
     * A device refuses such an app. Here a library is loaded, as some only name a newer system than they need.
     */
    @Override
    void checkHeader(LibraryFile libraryFile, MachO machO) {
        super.checkHeader(libraryFile, machO);
        SystemVersion minimum = new SystemVersion(getMinimumVersion(machO));
        boolean mac = isForMac(machO);
        SystemVersion needed = mac && !isHostSystem() ? minimum.ofMacToIos() : minimum;
        if (needed.packed() > version.packed()) {
            log.warn("{} is made for {} {} and newer, but the libraries are those of {} {}: a function or a class that came later is missing",
                    libraryFile.getName(), mac ? "macOS" : "iOS", minimum, isHostSystem() ? "macOS" : "iOS", version);
        }
    }

    /**
     * Makes a module of an image that is mapped and bound already.
     */
    private MachOModule loadImage(SharedCacheImage libraryFile, boolean loadNeeded) throws IOException {
        MachO machO = new MachO(new ByteBufferKaitaiStream(libraryFile.mapBuffer()));
        ImageLayout layout = scanLoadCommands(libraryFile, machO);
        MappedImage image = new MappedImage(libraryFile, cache.getBuffer(getLinkEditAddress(machO)), 0, layout.dyId);
        mapImage(image, machO);

        Map<String, Module> exportModules = loadExportModules(log, libraryFile, layout.dyId, image.exportDylibs, Collections.emptySet());
        Map<String, Module> neededLibraries = new LinkedHashMap<>();
        List<NeedLibrary> lazyLoadNeededList = loadNeeded ? loadNeededLibraries(log, libraryFile, layout.dyId, image.neededList, Collections.emptySet(), neededLibraries) : image.neededList;
        MachOModule module = createModule(machO, layout, image, layout.size, false, neededLibraries, lazyLoadNeededList, new LinkedHashMap<>(), exportModules);
        module.indirectSymbolBound = true;
        if (version.major >= 15) {
            setThreadLocalThunks(machO);
        }
        addModule(module, layout, false);
        onSystemModuleLoaded(module);
        notifyModuleLoaded(module);
        return module;
    }

    /**
     * dyld does so itself since iOS 15, and libdyld before.
     */
    private void setThreadLocalThunks(MachO machO) {
        for (MachO.LoadCommand command : machO.loadCommands()) {
            if (command.type() == MachO.LoadCommandType.SEGMENT_64) {
                for (MachO.SegmentCommand64.Section64 section : ((MachO.SegmentCommand64) command.body()).sections()) {
                    if ("__thread_vars".equals(section.sectName())) {
                        UnidbgPointer variables = Objects.requireNonNull(UnidbgPointer.pointer(emulator, section.addr()));
                        for (long offset = 0; offset < section.size(); offset += 24) { // the thunk, a key and the offset of the variable
                            variables.setPointer(offset, getTlvBootstrap());
                            if (cache.hasShortThreadLocals()) {
                                variables.setLong(offset + 16, variables.getInt(offset + 12));
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * @return of the symbols, which are in another file than the load commands since iOS 15
     */
    private static long getLinkEditAddress(MachO machO) {
        return machO.loadCommands().stream().filter(command -> command.type() == MachO.LoadCommandType.SEGMENT_64)
                .map(command -> (MachO.SegmentCommand64) command.body()).filter(segment -> "__LINKEDIT".equals(segment.segname()))
                .findFirst().orElseThrow(IllegalStateException::new).vmaddr();
    }

    private static final int LAZY_BOUND = 2;

    /**
     * Since iOS 27 an image can have libraries that are only loaded when it is about to use one of their symbols. The cache has the
     * addresses of these already, except for a library that is not in it, an internal one of Apple: then they are to be null.
     *
     * @param loaded what the image knows by whether this has been done, and dyld for which library
     * @return the path of the library
     */
    String bindLazyLibrary(MachOModule module, UnidbgPointer loaded) {
        ByteBuffer file = cache.getBuffer(getLinkEditAddress(module.machO));
        for (MachO.LoadCommand command : module.machO.loadCommands()) {
            if (command.type() != MachO.LoadCommandType.LAZY_LOAD_DYLIB_INFO) {
                continue;
            }
            int info = (int) ((MachO.LinkeditDataCommand) command.body()).dataOff();
            if (module.machHeader + file.getInt(info + 4) != loaded.peer) {
                continue;
            }
            String path = DyldSharedCache.readString(file, info + file.getInt(info));
            if ((file.getShort(info + 8) & LAZY_BOUND) == 0) {
                if (findSystemLibrary(path) != null) {
                    throw new UnsupportedOperationException(module.name + " has to be bound to " + path);
                }
                Pointer pointer = UnidbgPointer.pointer(emulator, module.machHeader + file.getInt(info + 12));
                for (int next; pointer != null; pointer = next == 0 ? null : pointer.share(next * 8L)) { // each has the distance to the next one
                    next = (int) (pointer.getLong(0) >>> 51) & 0x7ff;
                    pointer.setLong(0, 0);
                }
            }
            return path;
        }
        throw new IllegalStateException(module.name + " has no library for " + loaded);
    }

    /**
     * An image of the cache has its own addresses in its load commands, and not such from 0 on.
     */
    @Override
    void scanSegment(ImageLayout layout, String segname, long vmaddr, long vmsize, long filesize) {
        if (cache.isOutside(vmaddr)) {
            super.scanSegment(layout, segname, vmaddr, vmsize, filesize);
        } else if ("__TEXT".equals(segname)) {
            layout.size = vmaddr + vmsize;
        }
    }

    @Override
    void mapSegment(MappedImage image, String segname, Segment segment, MachO.VmProt initprot) {
        if (cache.isOutside(segment.vmAddr)) {
            super.mapSegment(image, segname, segment, initprot);
            return;
        }
        image.segments.add(segment);
        if ("__TEXT".equals(segname)) {
            image.machHeader = segment.vmAddr;
        }
        if (!"__LINKEDIT".equals(segname)) { // which all of them have together
            long end = segment.vmAddr + segment.vmSize;
            image.regions.add(new MemRegion(segment.vmAddr, segment.vmAddr, end, getProtection(initprot), image.libraryFile, segment.vmAddr));
        }
    }

}
