package com.github.unidbg.ios;

import com.github.unidbg.Module;

import com.github.unidbg.*;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmHook;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.FileChanges;
import com.github.unidbg.arm.backend.HostPages;
import com.github.unidbg.arm.context.Arm32RegisterContext;
import com.github.unidbg.arm.context.Arm64RegisterContext;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.ios.struct.kernel.Pthread;
import com.github.unidbg.ios.struct.kernel.Pthread32;
import com.github.unidbg.ios.struct.kernel.Pthread64;
import com.github.unidbg.ios.struct.sysctl.DyldAllImageInfos64;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryAllocBlock;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.MemoryBlockImpl;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.spi.AbstractLoader;
import com.github.unidbg.spi.InitFunctionFilter;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.spi.Loader;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.utils.Inspector;
import com.github.unidbg.virtualmodule.VirtualSymbol;
import com.sun.jna.Pointer;
import io.kaitai.MachO;
import io.kaitai.struct.ByteBufferKaitaiStream;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

public class MachOLoader extends AbstractLoader<DarwinFileIO> implements Memory, Loader, com.github.unidbg.ios.MachO {

    private static final Logger log = LoggerFactory.getLogger(MachOLoader.class);

    private boolean objcRuntime;

    /** The directory with the system of a device, or null when the libraries are those of iOS 7.1, with what unidbg adds to them. */
    final File firmware;

    final boolean hasBundledLibraries() {
        return firmware == null;
    }

    boolean isInSharedCache(long address) {
        return false;
    }

    final boolean isHostSystem() {
        return HostSystem.ROOT.equals(firmware);
    }

    /**
     * @return where a file of the system is when there is a firmware, null for a path that the system has nothing at
     */
    final File findFirmwareFile(String path) {
        return isHostSystem() ? HostSystem.findFile(path) : new File(firmware, path);
    }

    /**
     * @return Dyld64.PLATFORM_*, that of the system libraries
     */
    int getPlatform() {
        return Dyld64.PLATFORM_IOS;
    }

    /**
     * @return the major version of iOS that the system libraries are of, whatever version the target is told
     */
    int getLibraryVersion() {
        return 7;
    }

    private final AllImageInfos allImageInfos = new AllImageInfos(this);

    /**
     * @return the struct dyld_all_image_infos with the images that are loaded now
     */
    public UnidbgPointer updateAllImageInfos() {
        return allImageInfos.update(emulator);
    }

    /**
     * There is none with the libraries of iOS 7.1.
     */
    void describeSharedCache(DyldAllImageInfos64 infos) {
    }

    MachOLoader(Emulator<DarwinFileIO> emulator, UnixSyscallHandler<DarwinFileIO> syscallHandler, String[] envs) {
        this(emulator, syscallHandler, envs, null);
    }

    MachOLoader(Emulator<DarwinFileIO> emulator, UnixSyscallHandler<DarwinFileIO> syscallHandler, String[] envs, File firmware) {
        super(emulator, syscallHandler);
        this.firmware = firmware;
        this.imageStates = new ImageStateHandlers(emulator);

        mapStack();
        initializeTSD(envs);
        homeDirectory = Arrays.stream(envs).filter(env -> env.startsWith(FIXED_HOME)).map(env -> env.substring(FIXED_HOME.length())).findFirst().orElse(DarwinFileSystem.HOME_DIR);
        try {
            FileUtils.forceMkdir(new File(emulator.getFileSystem().getRootDir(), homeDirectory + "/tmp")); // that of a container, where libraries since iOS 10 put temporary files
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        setSystemVersion("7.1.2");
    }

    /**
     * What the kernel tells every process in a page of its own: that there is one CPU. The rest is zero, so without kHasEvent (0x1000)
     * among its capabilities a spin lock yields, and does not wait with WFE.
     */
    void mapCommPage() {
        backend.mem_map(COMM_PAGE, emulator.getPageSize(), UnicornConst.UC_PROT_READ);
        backend.mem_write(COMM_PAGE + 0x22, new byte[]{1}); // configured CPUs
        backend.mem_write(COMM_PAGE + 0x34, new byte[]{1, 1, 1}); // active, physical and logical CPUs
    }

    static final long COMM_PAGE = 0xffffff80001fc000L; // up to iOS 9, among the addresses of the kernel

    @SuppressWarnings("unchecked")
    @Override
    public void setLibraryResolver(LibraryResolver libraryResolver) {
        if (libraryResolver instanceof IOResolver) {
            syscallHandler.addIOResolver((IOResolver<DarwinFileIO>) libraryResolver);
        }
        super.setLibraryResolver(libraryResolver);

        // In this order, as each gets the next file descriptor
        syscallHandler.open(emulator, IO.STDIN, IOConstants.O_RDONLY);
        syscallHandler.open(emulator, IO.STDOUT, IOConstants.O_WRONLY);
        syscallHandler.open(emulator, IO.STDERR, IOConstants.O_WRONLY);
    }

    @Override
    protected LibraryFile createLibraryFile(File file) {
        return new MachOLibraryFile(file);
    }

    /**
     * Has Foundation, UIKit and other frameworks loaded in front of the first library, even if that does not use Objective-C.
     * For one that does they are loaded anyway.
     */
    public void setObjcRuntime(boolean objcRuntime) {
        this.objcRuntime = objcRuntime;
    }

    private String systemVersion;

    /**
     * The version of iOS that a 64-bit target is told, such as "16.6": by NSProcessInfo, UIDevice, SystemVersion.plist, the sysctl
     * kern.osproductversion, and by @available and #available, which decide with it whether to use what that version has. The
     * number of the build, the release of the kernel and the User-Agent of NSURLSession go with it. The libraries stay those of
     * iOS 7.1, or of the firmware, whose version is set at first. The initializers of the target ask too, so set it before it is
     * loaded.
     */
    public final void setSystemVersion(String systemVersion) {
        this.systemVersion = systemVersion;
        ((DarwinSyscallHandler) syscallHandler).release = isHostSystem() ? SystemRelease.ofHost() : SystemRelease.of(systemVersion);
        program.apple.setPointer(0, executablePath.share(new SystemVersion(systemVersion).major >= 9 ? 0 : EXECUTABLE_PATH.length(), 0));
    }

    public String getSystemVersion() {
        return systemVersion;
    }

    /** In front of the path of the program that the kernel gives it since iOS 9. */
    private static final String EXECUTABLE_PATH = "executable_path=";
    /** What libpthread hides pointers with, without which it does not start since iOS 13. The kernel takes a random number. */
    private static final String PTR_MUNGE = "ptr_munge=0x5e2d7b91c4a63f08";

    private final List<UnidbgPointer> envs = new ArrayList<>();

    private static final String FIXED_HOME = "CFFIXED_USER_HOME=";

    /**
     * Where the process has its own files, which is the container of an app.
     */
    final String homeDirectory;
    private UnidbgPointer executablePath;
    private UnidbgPointer ptrMunge;

    /** Those of the initializers. */
    private ProgramArguments program;
    private String[] programArguments = {};
    /** The struct ProgramVars with the addresses of what _NSGetArgc() and the like tell. */
    private UnidbgPointer vars;
    private Pointer errno;

    final void setErrnoPointer(Pointer errno) {
        Task task = emulator.get(Task.TASK_KEY);
        if (task == null || task.isMainThread()) { // the task of any other thread knows where its errno is
            this.errno = errno.getPointer(0);
        }
        this.setErrno(0);
    }

    public static final long __TSD_THREAD_SELF = 0;
    public static final long __TSD_ERRNO = 1;
    public static final long __TSD_MIG_REPLY = 2;
//    private static final int __PTK_FRAMEWORK_OBJC_KEY5 = 0x2d;

    /** What the newer Objective-C runtime needs with the frameworks of iOS 7.1, and without a dyld shared cache. */
    private static final List<String> OBJC_ENV = Arrays.asList(
            "OBJC_DISABLE_PREOPTIMIZATION=YES",
            "OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES",
            "OBJC_DISABLE_TAGGED_POINTERS=YES",
            "OBJC_DISABLE_TAG_OBFUSCATION=YES");

    /**
     * What a newer system has for the main thread, in bytes: its struct _pthread with all the thread specific data. That of iOS 7.1
     * uses the one that is made here only until it has its own.
     */
    private static final int MAIN_THREAD_SIZE = 0x4000;

    private void initializeTSD(String[] envs) {
        List<String> envList = new ArrayList<>(hasBundledLibraries() ? OBJC_ENV : Collections.emptyList());
        envList.add("MallocCorruptionAbort=0");
        for (String env : envs) {
            int index = env.indexOf('=');
            if (index != -1) {
                envList.add(env);
            }
        }
        for (String env : envList) {
            this.envs.add(writeStackString(env));
        }
        executablePath = writeStackString(EXECUTABLE_PATH + emulator.getProcessName());
        ptrMunge = writeStackString(PTR_MUNGE);
        program = createArguments();
        vars = allocateStack(ARM.alignSize(emulator.getPointerSize() * 5));
        vars.setPointer(0, null); // _NSGetMachExecuteHeader, LibDyldPatcher sets the others

        final Pointer thread = allocateStack(hasBundledLibraries() ? UnidbgStructure.calculateSize(emulator.is64Bit() ? Pthread64.class : Pthread32.class) : MAIN_THREAD_SIZE); // reserve space for pthread_internal_t
        Pthread pthread = Pthread.create(emulator, thread);
        pthread.setThreadId(emulator.getPid()); // as thread_selfid gives it, and a recursive mutex tells its thread by it
        pthread.pack();

        // Its offset in the struct is fixed, 0xa4 in 32-bit code: with another objc does not initialize
        final UnidbgPointer tsd = pthread.getTSD(); // tsd size
        assert tsd != null;
        tsd.setPointer(__TSD_THREAD_SELF, thread);
        tsd.setPointer(__TSD_ERRNO * emulator.getPointerSize(), errno);
        tsd.setPointer(__TSD_MIG_REPLY * emulator.getPointerSize(), null);
        if (!hasBundledLibraries()) { // the struct of later systems has the id right before the data, where dyld puts it
            thread.setLong(Pthread.getTsdOffset(emulator) - 8, emulator.getPid());
        }

        if (emulator.is32Bit()) {
            backend.reg_write(ArmConst.UC_ARM_REG_C13_C0_3, tsd.peer);
        } else {
            backend.reg_write(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0, tsd.peer);
        }

        long sp = getStackPoint();
        sp &= (~(emulator.is64Bit() ? 15 : 7));
        setStackPoint(sp);

        if (log.isDebugEnabled()) {
            log.debug("initializeTSD tsd={}, thread={}, environ={}, vars={}, sp=0x{}, errno={}", tsd, thread, program.envp, vars, Long.toHexString(getStackPoint()), errno);
        }

        addModuleListener(new LibDyldPatcher(vars, () -> program));
    }

    /**
     * Sets the arguments behind the name of the program, for the initializers too: Foundation has some of them read the arguments,
     * and keeps these. Does nothing when libraries are there already, whose initializers have run.
     */
    final void setProgramArguments(String... args) {
        if (modules.isEmpty()) {
            programArguments = args;
            program = createArguments(args);
        }
    }

    private ProgramArguments createArguments(String... args) {
        List<UnidbgPointer> pointers = new ArrayList<>(args.length + 1);
        pointers.add(writeStackString(emulator.getProcessName()));
        for (String arg : args) {
            pointers.add(writeStackString(arg));
        }
        UnidbgPointer path = program == null ? executablePath : program.apple.getPointer(0);
        return new ProgramArguments(this, emulator.getPointerSize(), pointers, envs, Arrays.asList(path, ptrMunge));
    }

    /**
     * What the main function of a program gets. An app does not see the arguments elsewhere.
     */
    final ProgramArguments createMainArguments(Module executable, String... args) {
        if (Arrays.equals(args, programArguments)) {
            return program;
        }
        ProgramArguments arguments = createArguments(args);
        if (!isPayloadModule(executable)) {
            setArguments(arguments);
        }
        return arguments;
    }

    void setArguments(ProgramArguments arguments) {
        vars.getPointer(emulator.getPointerSize()).setInt(0, arguments.argc);
        vars.getPointer(2L * emulator.getPointerSize()).setPointer(0, arguments.argv);
    }

    public final void onExecutableLoaded(String executable) {
        if (callInitFunction) {
            for (MachOModule m : modules.values().toArray(new MachOModule[0])) {
                boolean needCallInit = m.symbolNotBound.isEmpty() || isPayloadModule(m) || m.getPath().equals(executable);
                if (needCallInit) {
                    initialize(m);
                }
                notifyInitialized(m);
            }
        }
    }

    /**
     * Calls the +load methods and then the initializers of the module, after those of the libraries that it needs.
     */
    void initialize(MachOModule module) {
        module.initialize(this::callInitFunctions);
    }

    /**
     * As {@link #initialize}, but not those of the libraries that the module needs.
     */
    final void initializeAlone(MachOModule module) {
        module.initializeAlone(this::callInitFunctions);
    }

    private void callInitFunctions(MachOModule module) {
        notifyInitialized(module);
        module.callInitFunctions(emulator);
    }

    /**
     * Has the Objective-C runtime call the +load methods.
     *
     * @param module which the libraries that it needs were initialized for
     */
    private void notifyInitialized(MachOModule module) {
        call(getInitCalls(module));
        call(imageStates.getInitializedCalls(module));
    }

    private void call(List<long[]> calls) {
        for (long[] call : calls) {
            Module.emulateFunction(emulator, call[0], Arrays.stream(call).skip(1).boxed().toArray());
        }
    }

    /**
     * Tells who asked for it of the images that were bound.
     */
    private void notifyBound() {
        List<MachOModule> modules = new ArrayList<>(this.modules.values());
        call(getNotifications(modules));
        call(getMappedCalls(modules));
        for (MachOModule module : modules) {
            if (!module.isVirtual() && (emulator.is64Bit() || !module.executable)) {
                notifyAdded(module);
            }
        }
        call(getBulkCalls(modules));
        call(imageStates.getBoundCalls(modules));
    }

    /**
     * @return the call that tells debuggers of those of the modules that they were not told of yet
     */
    final List<long[]> getNotifications(Collection<MachOModule> modules) {
        return allImageInfos.getNotifications(emulator, modules);
    }

    /**
     * @return the calls that tell the Objective-C runtime of those of the modules that it was not told of yet
     */
    final List<long[]> getMappedCalls(Collection<MachOModule> modules) {
        if (objcCallbacks == null) {
            return Collections.emptyList();
        }
        List<MachOModule> added = modules.stream().filter(module -> !module.isVirtual() && !module.objcNotifyMapped).collect(Collectors.toList());
        if (added.isEmpty()) {
            return Collections.emptyList();
        }
        added.forEach(module -> module.objcNotifyMapped = true);
        Collections.reverse(added); // it begins with the last one, which is to be a library that the others need
        return objcCallbacks.createMappedCalls(emulator.getSvcMemory(), added);
    }

    /**
     * @return the call that has the Objective-C runtime call the +load methods of the module when it knows it, but has not done so yet
     */
    final List<long[]> getInitCalls(MachOModule module) {
        if (!module.objcNotifyMapped || module.objcNotifyInit) {
            return Collections.emptyList();
        }
        module.objcNotifyInit = true;
        return Collections.singletonList(objcCallbacks.createInitCall(emulator.getSvcMemory(), module));
    }

    /**
     * @return the calls that tell of those of the modules that were not told of yet, all at once
     */
    final List<long[]> getBulkCalls(List<MachOModule> modules) {
        List<long[]> calls = new ArrayList<>();
        for (UnidbgPointer callback : bulkImageCallbacks) {
            List<MachOModule> added = modules.stream().filter(module -> !module.isVirtual() && module.addImageCallSet.add(callback)).collect(Collectors.toList());
            if (!added.isEmpty()) {
                calls.add(createBulkCall(callback, added));
            }
        }
        return calls;
    }

    /**
     * @return the callback and what it gets: unsigned imageCount, const struct mach_header* mhs[], const char* paths[]
     */
    final long[] createBulkCall(UnidbgPointer callback, List<MachOModule> modules) {
        ImageArrays images = new ImageArrays(emulator.getSvcMemory(), modules);
        return new long[]{callback.peer, images.count, images.headers.peer, images.paths.peer};
    }

    private void notifyAdded(MachOModule module) {
        for (UnidbgPointer callback : addImageCallbacks) {
            if (module.addImageCallSet.add(callback)) {
                log.debug("notifyAdded callback={}, module={}", callback, module.name);
                Module.emulateFunction(emulator, callback.peer, UnidbgPointer.pointer(emulator, module.machHeader), UnidbgPointer.pointer(emulator, module.slide));
            }
        }
        for (UnidbgPointer callback : loadImageCallbacks) {
            if (module.addImageCallSet.add(callback)) {
                call(Collections.singletonList(module.createLoadCall(callback)));
            }
        }
    }

    @Override
    protected Module loadInternal(LibraryFile libraryFile, boolean forceCallInit) {
        try {
            return loadInternal(libraryFile, forceCallInit, true);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private MachOModule loadInternal(LibraryFile libraryFile, boolean forceCallInit, boolean checkBootstrap) throws IOException {
        MachOModule module = loadInternalPhase(libraryFile, true, checkBootstrap, Collections.emptyList());
        loadLazyLibraries();

        for (MachOModule m : modules.values()) {
            processBind(m);
        }
        notifyBound();

        if (callInitFunction || forceCallInit) {
            MachOModule[] modules = this.modules.values().toArray(new MachOModule[0]);
            for (MachOModule m : modules) {
                if (isPayloadModule(m)) {
                    continue;
                }
                if (m.symbolNotBound.isEmpty() || forceCallInit) {
                    initialize(m);
                }
            }
        }

        for (MachOModule m : modules.values().toArray(new MachOModule[0])) {
            if (callInitFunction && isPayloadModule(m)) { // onExecutableLoaded initializes it
                continue;
            }
            notifyInitialized(m);
        }
        if (callInitFunction && !isPayloadModule(module)) {
            module.checkInitialized();
        }

        return module;
    }

    private com.github.unidbg.ios.Loader loader;

    public void setLoader(com.github.unidbg.ios.Loader loader) {
        this.loader = loader;
    }

    final boolean isPayloadModule(Module module) {
        return loader != null && loader.isPayloadModule(module.getPath());
    }

    MachOModule loadInternalPhase(LibraryFile libraryFile, boolean loadNeeded, boolean checkBootstrap, Collection<RunPath> parentRunPaths) {
        try {
            ByteBuffer buffer = libraryFile.mapBuffer();
            return loadInternalPhase(libraryFile, buffer, loadNeeded, checkBootstrap, parentRunPaths);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private MachOModule loadInternalPhase(LibraryFile libraryFile, ByteBuffer buffer,
                                          boolean loadNeeded, boolean checkBootstrap, Collection<RunPath> parentRunPaths) throws IOException {
        MachO machO = new MachO(new ByteBufferKaitaiStream(buffer));
        if (machO.magic() == MachO.MagicType.FAT_BE) {
            return loadInternalPhase(libraryFile, slice(findSlice(machO), buffer), loadNeeded, checkBootstrap, parentRunPaths);
        }
        checkHeader(libraryFile, machO);

        final boolean isExecutable = machO.header().filetype() == MachO.FileType.EXECUTE;
        final boolean isPositionIndependent = (machO.header().flags() & MH_PIE) != 0;

        if (checkBootstrap && !isExecutable) {
            boolean usesObjc = usesObjc(machO);
            if (executableModule == null) {
                loadBootstrap(libraryFile, hasBundledLibraries() && (objcRuntime || usesObjc), machO);
            } else if (usesObjc && hasBundledLibraries() && !modules.containsKey(FilenameUtils.getName(UI_KIT))) {
                LibraryFile uiKit = resolveLibrary(libraryFile, UI_KIT, Collections.emptySet());
                if (uiKit != null) { // the resolver can exclude it
                    loadInternalPhase(uiKit, true, false, Collections.emptySet());
                }
            }
        }

        long start = System.currentTimeMillis();
        ImageLayout layout = scanLoadCommands(libraryFile, machO);
        layout.runPaths.addAll(parentRunPaths);
        final String dyId = layout.dyId;

        MachOModule loaded = layout.installPath == null ? null : path_modules.get(layout.installPath);
        if (loaded != null) { // dyld gives the image with the same install path too
            log.info("{} is not loaded from {}, the one from {} already is", layout.installPath, libraryFile.getPath(), loaded.getPath());
            return loaded;
        }

        final long loadBase = isExecutable ? 0 : mmapBaseAddress;
        if (isExecutable) {
            long end = loadBase + layout.size;
            if (end >= mmapBaseAddress) {
                setMMapBaseAddress(end);
            }
        } else {
            setMMapBaseAddress(loadBase + layout.size);
        }

        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(layout.uuid, "start map dyid=" + dyId + ", base=0x" + Long.toHexString(loadBase) + ", size=0x" + Long.toHexString(layout.size) + ", rpath=" + layout.runPaths + ", uuid=" + Utils.toUUID(layout.uuid)));
        }

        MappedImage image = new MappedImage(libraryFile, buffer, loadBase, dyId);
        if (checkBootstrap && isExecutable && hasBundledLibraries()) {
            image.neededList.add(new NeedLibrary(UI_KIT, false, false));
        }
        mapImage(image, machO);

        Map<String, String> swiftLibraries = findSwiftLibraries(libraryFile, layout, image.neededList);
        for (String swiftLibrary : swiftLibraries.values()) {
            image.neededList.add(new NeedLibrary(swiftLibrary, false, false));
        }

        Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + dyId);
        if (!log.isDebugEnabled()) {
            log = MachOLoader.log;
        }
        if (log.isDebugEnabled()) {
            log.debug("load dyId={}, base=0x{}, dyldInfoCommand={}, loadNeeded={}, regions={}, isPositionIndependent={}", dyId, Long.toHexString(loadBase), layout.dyldInfoCommand, loadNeeded, image.regions, isPositionIndependent);
        }

        Set<RunPath> runPaths = layout.runPaths;
        if (runPaths.isEmpty()) {
            runPaths.add(new RunPath(libraryFile, FilenameUtils.getFullPathNoEndSeparator(layout.dylibPath)));
        }
        loadingPaths.add(layout.installPath);
        Map<String, Module> exportModules = loadExportModules(log, libraryFile, dyId, image.exportDylibs, runPaths);

        Map<String, Module> neededLibraries = new LinkedHashMap<>();
        Map<String, Module> upwardLibraries = new LinkedHashMap<>();
        final List<NeedLibrary> lazyLoadNeededList = loadNeeded ? loadNeededLibraries(log, libraryFile, dyId, image.neededList, runPaths, neededLibraries) : image.neededList;
        String additions = ADDITIONS.get(layout.installPath);
        if (additions != null && emulator.is64Bit() && hasBundledLibraries()) { // after the needed libraries, which it uses when it is initialized
            Map<String, Module> added = loadExportModules(log, libraryFile, dyId, Collections.singletonList(additions), runPaths);
            exportModules.putAll(added);
            MachOModule network = FOUNDATION.equals(layout.installPath) ? modules.get("CFNetwork") : null;
            if (network != null) { // where a program made for iOS 12 looks for the metrics of NSURLSession
                network.exportModules.putAll(added);
            }
        }

        for (Map.Entry<String, String> entry : swiftLibraries.entrySet()) {
            MachOModule framework = modules.get(entry.getKey());
            MachOModule swiftLibrary = modules.get(FilenameUtils.getName(entry.getValue()));
            if (framework != null && swiftLibrary != null) { // none is loaded without the needed libraries
                framework.exportModules.put(FilenameUtils.getBaseName(swiftLibrary.name), swiftLibrary);
            }
        }

        if (log.isDebugEnabled()) {
            log.debug("load dyId={}, base=0x{}, neededLibraries={}, upwardLibraries={}", dyId, Long.toHexString(loadBase), neededLibraries, upwardLibraries);
        }

        MachOModule module = createModule(machO, layout, image, layout.size, isExecutable, neededLibraries, lazyLoadNeededList, upwardLibraries, exportModules);
        module.runPaths = runPaths;
        addModule(module, layout, isExecutable);
        loadingPaths.remove(layout.installPath);
        processRebase(log, module);
        onSystemModuleLoaded(module);

        if (image.entryPointCommand != null) {
            module.setEntryPoint(image.entryPointCommand.entryOff());
        }

        if (log.isDebugEnabled()) {
            log.debug("Load library {} offset={}ms", dyId, System.currentTimeMillis() - start);
        }
        notifyModuleLoaded(module);
        return module;
    }

    final MachOModule createModule(MachO machO, ImageLayout layout, MappedImage image, long size, boolean isExecutable, Map<String, Module> neededLibraries,
                                   List<NeedLibrary> lazyLoadNeededList, Map<String, Module> upwardLibraries, Map<String, Module> exportModules) {
        InitFunctionFilter initFunctionFilter = libraryResolver instanceof InitFunctionFilter ? (InitFunctionFilter) libraryResolver : null;
        return new MachOModule(machO, layout.dyId, image.loadBase, size, neededLibraries, image.regions,
                image.symtabCommand, image.dysymtabCommand, image.buffer, lazyLoadNeededList, upwardLibraries, exportModules, layout.dylibPath, emulator,
                layout.dyldInfoCommand, layout.chainedFixups, layout.exportsTrie, program, vars, image.machHeader, isExecutable, this, hookListeners, image.ordinalList,
                image.fEHFrameSection, image.fUnwindInfoSection, image.threadLocalSection, image.objcSections, image.segments.toArray(new Segment[0]), image.libraryFile, initFunctionFilter);
    }

    /**
     * The slice of a fat file for the CPU of the emulator, armv7 first.
     */
    private MachO.FatArch findSlice(MachO machO) {
        Map<Long, MachO.FatArch> archMap = new HashMap<>();
        for (MachO.FatArch arch : machO.fatHeader().fatArchs()) {
            if ((arch.cputype() == MachO.CpuType.ARM && emulator.is32Bit()) || (arch.cputype() == MachO.CpuType.ARM64 && emulator.is64Bit())) {
                archMap.put(arch.cpusubtype(), arch);
            }
        }
        MachO.FatArch arch = archMap.get(CPU_SUBTYPE_ARM_V7);
        if (arch == null) {
            Iterator<MachO.FatArch> iterator = archMap.values().iterator();
            if (iterator.hasNext()) {
                arch = iterator.next();
            }
        }
        if (arch == null) {
            throw new IllegalArgumentException("find arch failed");
        }
        return arch;
    }

    private static ByteBuffer slice(MachO.FatArch arch, ByteBuffer buffer) {
        buffer.limit((int) (arch.offset() + arch.size()));
        buffer.position((int) arch.offset());
        if (log.isDebugEnabled()) {
            log.debug("loadFatArch={}, cpuSubType={}", arch.cputype(), arch.cpusubtype());
        }
        return buffer.slice();
    }

    /**
     * @return where the program is in its file: at 0 when that has no other slice
     */
    final long getProgramOffset() {
        try {
            MachO machO = new MachO(new ByteBufferKaitaiStream(executableModule.getLibraryFile().mapBuffer()));
            return machO.magic() == MachO.MagicType.FAT_BE ? findSlice(machO).offset() : 0;
        } catch (IOException e) {
            throw new UncheckedIOException(executableModule.getPath(), e);
        }
    }

    /**
     * Checks that the image is a dylib or an executable for the CPU of the emulator.
     */
    void checkHeader(LibraryFile libraryFile, MachO machO) {
        MachO.MagicType magic = machO.magic();
        switch (magic) {
            case MACHO_LE_X86: // ARM
                if (machO.header().cputype() != MachO.CpuType.ARM) {
                    throw new UnsupportedOperationException("cpuType=" + machO.header().cputype());
                }
                if (emulator.is64Bit()) {
                    throw new UnsupportedOperationException("NOT 64 bit executable: " + libraryFile.getName());
                }
                break;
            case MACHO_LE_X64:
                if (machO.header().cputype() != MachO.CpuType.ARM64) {
                    throw new UnsupportedOperationException("cpuType=" + machO.header().cputype());
                }
                if (emulator.is32Bit()) {
                    throw new UnsupportedOperationException("NOT 32 bit executable: " + libraryFile.getName());
                }
                break;
            default:
                throw new UnsupportedOperationException("magic=" + magic);
        }

        switch (machO.header().filetype()) {
            case DYLIB:
            case BUNDLE:
            case EXECUTE:
                break;
            default:
                throw new UnsupportedOperationException("fileType=" + machO.header().filetype());
        }
    }

    private static final String LIB_SYSTEM = "/usr/lib/libSystem.B.dylib";

    /**
     * What newer systems added to a library of iOS 7.1 is in one of its own, which the library exports as if it had it itself.
     */
    private static final Map<String, String> ADDITIONS = new HashMap<>();
    private static final String FOUNDATION = "/System/Library/Frameworks/Foundation.framework/Foundation";

    static {
        ADDITIONS.put(LIB_SYSTEM, "/usr/lib/system/libsystem_additions.dylib");
        ADDITIONS.put("/usr/lib/libobjc.A.dylib", "/usr/lib/system/libsystem_additions.dylib");
        ADDITIONS.put("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", "/usr/lib/libcorefoundation_additions.dylib");
        ADDITIONS.put("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", "/usr/lib/libcorefoundation_additions.dylib");
        ADDITIONS.put("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", "/usr/lib/libcorefoundation_additions.dylib");
        ADDITIONS.put(FOUNDATION, "/usr/lib/libfoundation_additions.dylib");
        ADDITIONS.put("/System/Library/Frameworks/Security.framework/Security", "/usr/lib/libsecurity_additions.dylib");
        ADDITIONS.put("/usr/lib/swift/libswiftFoundation.dylib", "/usr/lib/swift/libswiftFoundation_additions.dylib");
    }

    private static final String FRAMEWORKS = "/System/Library/Frameworks/";
    private static final String SWIFT_LIBRARIES = "/usr/lib/swift/";
    private static final String SWIFT_CORE = SWIFT_LIBRARIES + "libswiftCore.dylib";

    /**
     * The Swift part of a framework used to be a library in /usr/lib/swift. Since iOS 16 it has been moving into the framework itself,
     * where a program made for such a system looks for it. Here it still is that library, which the framework exports to programs in Swift.
     *
     * @return the library by the name of the framework, for each one that the image links
     */
    private Map<String, String> findSwiftLibraries(LibraryFile libraryFile, ImageLayout layout, List<NeedLibrary> neededList) throws IOException {
        if (emulator.is32Bit() || !hasBundledLibraries() || neededList.stream().noneMatch(library -> SWIFT_CORE.equals(library.path)) ||
                layout.installPath != null && layout.installPath.startsWith(SWIFT_LIBRARIES)) {
            return Collections.emptyMap();
        }
        Map<String, String> swiftLibraries = new LinkedHashMap<>();
        for (NeedLibrary library : neededList) {
            if (library.path.startsWith(FRAMEWORKS)) {
                String framework = FilenameUtils.getName(library.path);
                String swiftLibrary = SWIFT_LIBRARIES + "libswift" + framework + ".dylib";
                if (resolveLibrary(libraryFile, swiftLibrary, Collections.emptySet()) != null) {
                    swiftLibraries.put(framework, swiftLibrary);
                }
            }
        }
        return swiftLibraries;
    }

    private static final String UI_KIT = "/System/Library/Frameworks/UIKit.framework/UIKit";

    /**
     * Whether the image links the Objective-C runtime or a framework, as all code in Objective-C and Swift does.
     */
    private static boolean usesObjc(MachO machO) {
        for (MachO.LoadCommand command : machO.loadCommands()) {
            switch (command.type()) {
                case LOAD_DYLIB:
                case LOAD_WEAK_DYLIB:
                case LOAD_UPWARD_DYLIB:
                case REEXPORT_DYLIB:
                    String name = ((MachO.DylibCommand) command.body()).name();
                    if ("/usr/lib/libobjc.A.dylib".equals(name) || name.startsWith("/System/Library/")) {
                        return true;
                    }
                    break;
                default:
                    break;
            }
        }
        return false;
    }

    /**
     * @return the version of the SDK that the image was built with, as a load command has it, or 0 when it does not tell
     */
    static int getSdkVersion(MachO machO) {
        return getVersion(machO, MachO.VersionMinCommand::sdk, MachO.BuildVersionCommand::sdk);
    }

    /**
     * @return the oldest version of iOS that the image is made for, or 0 when it does not tell
     */
    static int getMinimumVersion(MachO machO) {
        return getVersion(machO, MachO.VersionMinCommand::version, MachO.BuildVersionCommand::minos);
    }

    static boolean isForMac(MachO machO) {
        return machO.loadCommands().stream().anyMatch(command -> command.type() == MachO.LoadCommandType.BUILD_VERSION &&
                ((MachO.BuildVersionCommand) command.body()).platform() == MachO.BuildVersionCommand.BuildPlatform.MACOS);
    }

    private static int getVersion(MachO machO, Function<MachO.VersionMinCommand, MachO.Version> older, Function<MachO.BuildVersionCommand, MachO.Version> newer) {
        for (MachO.LoadCommand command : machO.loadCommands()) {
            switch (command.type()) {
                case VERSION_MIN_IPHONEOS:
                    return encode(older.apply((MachO.VersionMinCommand) command.body()));
                case BUILD_VERSION:
                    return encode(newer.apply((MachO.BuildVersionCommand) command.body()));
                default:
                    break;
            }
        }
        return 0;
    }

    private static int encode(MachO.Version version) {
        return version.major() << 16 | version.minor() << 8 | version.p1();
    }

    /**
     * The libraries of the system keep to what a program for an older SDK knows, and some ask for that in their initializers.
     * The program that a library is from is not here, so the one in its place says that it was built with the same SDK. Before
     * iOS 11 CoreFoundation compares the versions of the frameworks that the program is linked with instead.
     */
    private ByteBuffer createProgram(ByteBuffer bootstrap, MachO library) {
        byte[] image = new byte[bootstrap.remaining()];
        bootstrap.get(image);
        ByteBuffer program = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        int sdkVersion = getSdkVersion(library);
        if (sdkVersion != 0) {
            int command = HEADER_SIZE;
            while (program.getInt(command) != (int) MachO.LoadCommandType.VERSION_MIN_IPHONEOS.id()) {
                command += program.getInt(command + 4);
            }
            program.putInt(command + 12, sdkVersion);
        }
        if (!hasBundledLibraries()) {
            for (MachO.LoadCommand command : library.loadCommands()) {
                if (command.type() == MachO.LoadCommandType.LOAD_DYLIB && COMPARED_FRAMEWORKS.contains(((MachO.DylibCommand) command.body()).name())) {
                    addLibrary(program, (MachO.DylibCommand) command.body());
                }
            }
        }
        return ByteBuffer.wrap(image);
    }

    private static final int HEADER_SIZE = 32; // of a struct mach_header_64

    private static final List<String> COMPARED_FRAMEWORKS = Arrays.asList(
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", "/System/Library/Frameworks/Foundation.framework/Foundation", UI_KIT);

    /**
     * Adds a command behind the others, where nearly a page is free.
     */
    private static void addLibrary(ByteBuffer program, MachO.DylibCommand library) {
        byte[] name = library.name().getBytes(StandardCharsets.UTF_8);
        int count = program.getInt(16), size = program.getInt(20);
        int nameOffset = 24, commandSize = (int) ARM.alignSize(nameOffset + name.length + 1, 8);
        program.putInt(16, count + 1).putInt(20, size + commandSize);
        ByteBuffer command = program.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        command.position(HEADER_SIZE + size);
        command.putInt((int) MachO.LoadCommandType.LOAD_DYLIB.id()).putInt(commandSize).putInt(nameOffset);
        command.putInt((int) library.timestamp()).putInt((int) library.currentVersion()).putInt((int) library.compatibilityVersion()).put(name);
    }

    private void loadBootstrap(LibraryFile libraryFile, boolean objcRuntime, MachO library) throws IOException {
        URL url = getClass().getResource(objcRuntime ? "/ios/bootstrap_objc" : "/ios/bootstrap");
        String path = "unidbg_bootstrap";
        if (libraryFile instanceof DarwinLibraryFile) {
            path = ((DarwinLibraryFile) libraryFile).resolveBootstrapPath();
        }
        loadInternal(new URLibraryFile(url, path, null) {
            @Override
            public ByteBuffer mapBuffer() throws IOException {
                return createProgram(super.mapBuffer(), library);
            }
        }, false, false);
    }

    /**
     * What the load commands tell before the image is mapped.
     */
    static final class ImageLayout {
        final Set<RunPath> runPaths = new LinkedHashSet<>(2);
        String dyId;
        String dylibPath;
        String installPath; // null unless the image has an absolute one
        long size;
        boolean finalSegment;
        MachO.DyldInfoCommand dyldInfoCommand;
        MachO.LinkeditDataCommand chainedFixups;
        MachO.LinkeditDataCommand exportsTrie;
        MachOModule subModule;
        byte[] uuid;

        ImageLayout(String dyId, String dylibPath) {
            this.dyId = dyId;
            this.dylibPath = dylibPath;
        }
    }

    final ImageLayout scanLoadCommands(LibraryFile libraryFile, MachO machO) {
        ImageLayout layout = new ImageLayout(libraryFile.getName(), FilenameUtils.normalize(libraryFile.getPath(), true));
        for (MachO.LoadCommand command : machO.loadCommands()) {
            switch (command.type()) {
                case DYLD_INFO:
                case DYLD_INFO_ONLY:
                    if (layout.dyldInfoCommand != null) {
                        throw new IllegalStateException("dyldInfoCommand=" + layout.dyldInfoCommand);
                    }
                    layout.dyldInfoCommand = (MachO.DyldInfoCommand) command.body();
                    break;
                case DYLD_CHAINED_FIXUPS:
                    if (layout.chainedFixups != null) {
                        throw new IllegalStateException("chainedFixups=" + layout.chainedFixups);
                    }
                    layout.chainedFixups = (MachO.LinkeditDataCommand) command.body();
                    break;
                case DYLD_EXPORTS_TRIE:
                    if (layout.exportsTrie != null) {
                        throw new IllegalStateException("exportsTrie=" + layout.exportsTrie);
                    }
                    layout.exportsTrie = (MachO.LinkeditDataCommand) command.body();
                    break;
                case SEGMENT: {
                    MachO.SegmentCommand segment = (MachO.SegmentCommand) command.body();
                    scanSegment(layout, segment.segname(), segment.vmaddr(), segment.vmsize(), segment.filesize());
                    break;
                }
                case SEGMENT_64: {
                    MachO.SegmentCommand64 segment = (MachO.SegmentCommand64) command.body();
                    scanSegment(layout, segment.segname(), segment.vmaddr(), segment.vmsize(), segment.filesize());
                    break;
                }
                case ID_DYLIB:
                    scanDylibId(layout, (MachO.DylibCommand) command.body());
                    break;
                case LOAD_DYLIB:
                // case LOAD_WEAK_DYLIB:
                case REEXPORT_DYLIB:
                case LOAD_UPWARD_DYLIB:
                case SYMTAB:
                case DYSYMTAB:
                    break;
                case ENCRYPTION_INFO:
                case ENCRYPTION_INFO_64:
                    MachO.EncryptionInfoCommand encryptionInfoCommand = (MachO.EncryptionInfoCommand) command.body();
                    if (encryptionInfoCommand.cryptid() != 0) {
                        throw new UnsupportedOperationException("Encrypted file: " + libraryFile.getName());
                    }
                    break;
                case UUID:
                    layout.uuid = ((MachO.UuidCommand) command.body()).uuid();
                    break;
                case FUNCTION_STARTS:
                case DATA_IN_CODE:
                case CODE_SIGNATURE:
                case SOURCE_VERSION:
                case SEGMENT_SPLIT_INFO:
                case DYLIB_CODE_SIGN_DRS:
                case SUB_FRAMEWORK:
                case VERSION_MIN_IPHONEOS:
                case LOAD_DYLINKER:
                case MAIN:
                case ROUTINES:
                case ROUTINES_64:
                case LOAD_WEAK_DYLIB:
                case BUILD_VERSION:
                // Implementations of a function for some processes or processors: the image is linked with the default one
                case FUNCTION_VARIANTS:
                case FUNCTION_VARIANT_FIXUPS:
                case LAZY_LOAD_DYLIB_INFO: // for _dyld_lazy_load
                    break;
                case SUB_CLIENT:
                    String name = ((MachO.SubCommand) command.body()).name().value();
                    MachOModule module = (MachOModule) findModule(name);
                    if (module == null) {
                        log.debug("Find sub client failed: {}", name);
                    } else {
                        layout.subModule = module;
                    }
                    break;
                case RPATH:
                    layout.runPaths.add(new RunPath(libraryFile, ((MachO.RpathCommand) command.body()).path()));
                    break;
                default:
                    log.info("Not handle loadCommand={}, dylibPath={}", command.type(), layout.dylibPath);
                    break;
            }
        }
        return layout;
    }

    /**
     * Checks a segment of the image, and grows the size of the image to the end of it.
     */
    void scanSegment(ImageLayout layout, String segname, long vmaddr, long vmsize, long filesize) {
        if ("__PAGEZERO".equals(segname)) {
            return;
        }
        if (filesize > vmsize) {
            throw new IllegalStateException(String.format("malformed mach-o image: segment %s filesize is larger than vmsize", segname));
        }
        if (layout.finalSegment) {
            throw new IllegalStateException("finalSegment");
        }
        if (((vmaddr + vmsize) % emulator.getPageSize()) != 0) {
            layout.finalSegment = true;
        }
        if (vmaddr % emulator.getPageSize() != 0) {
            throw new IllegalArgumentException("vmaddr not page aligned");
        }
        if (vmsize == 0) {
            return;
        }
        long high = vmaddr + ARM.alignSize(vmsize, emulator.getPageSize());
        if (layout.size < high) {
            layout.size = high;
        }
    }

    private void scanDylibId(ImageLayout layout, MachO.DylibCommand dylibCommand) {
        String dylibName = dylibCommand.name();
        if (dylibName.startsWith("/")) {
            layout.installPath = dylibName;
        }
        String dylibPath = layout.dylibPath;
        if (loader != null && loader.isPayloadModule(dylibPath)) {
            dylibPath = dylibPath.replace("@executable_path/", "");
        } else if (dylibName.startsWith("/")) {
            dylibPath = dylibName;
        }
        int index = dylibPath.indexOf('/'); // unidbg build frameworks
        if (index != -1) {
            String first = dylibPath.substring(0, index);
            String second = dylibPath.substring(index + 1);
            if (first.equals(second)) {
                dylibPath = "/System/Library/Frameworks/" + first + ".framework/" + first;
            }
        }
        layout.dylibPath = dylibPath;
        layout.dyId = FilenameUtils.getName(dylibName);
    }

    /**
     * An image being mapped: where it goes, and what its module is made of.
     */
    static final class MappedImage {
        final LibraryFile libraryFile;
        final ByteBuffer buffer;
        final long loadBase;
        final String dyId;
        final List<NeedLibrary> neededList = new ArrayList<>();
        final List<MemRegion> regions = new ArrayList<>(5);
        final List<String> exportDylibs = new ArrayList<>();
        final List<String> ordinalList = new ArrayList<>();
        final Map<String, MachO.SegmentCommand64.Section64> objcSections = new HashMap<>();
        final List<Segment> segments = new ArrayList<>(10);
        long machHeader = -1;
        MachO.SymtabCommand symtabCommand;
        MachO.DysymtabCommand dysymtabCommand;
        MachO.EntryPointCommand entryPointCommand;
        Section fEHFrameSection;
        Section fUnwindInfoSection;
        /** The initial content of the thread local variables: __thread_data and __thread_bss, which follow each other. */
        Section threadLocalSection;

        MappedImage(LibraryFile libraryFile, ByteBuffer buffer, long loadBase, String dyId) {
            this.libraryFile = libraryFile;
            this.buffer = buffer;
            this.loadBase = loadBase;
            this.dyId = dyId;
        }

        void addNeeded(MachO.DylibCommand dylibCommand, boolean upward, boolean weak) {
            ordinalList.add(dylibCommand.name());
            if (libraryFile instanceof SharedCacheImage && dylibCommand.isInitializedLater()) {
                return; // the cache is bound already, and what needs the library loads it
            }
            neededList.add(new NeedLibrary(dylibCommand.name(), upward, weak));
        }
    }

    /**
     * Maps the segments of the image, and collects the rest of what its load commands give.
     */
    final void mapImage(MappedImage image, MachO machO) {
        for (MachO.LoadCommand command : machO.loadCommands()) {
            switch (command.type()) {
                case SEGMENT: {
                    MachO.SegmentCommand segment = (MachO.SegmentCommand) command.body();
                    for (MachO.SegmentCommand.Section section : segment.sections()) {
                        checkSection(image.dyId, segment.segname(), section.sectName());
                    }
                    mapSegment(image, segment.segname(), new Segment(segment.vmaddr(), segment.vmsize(), segment.fileoff(), segment.filesize()), segment.initprot());
                    break;
                }
                case SEGMENT_64: {
                    MachO.SegmentCommand64 segment = (MachO.SegmentCommand64) command.body();
                    scanSections(image, segment);
                    mapSegment(image, segment.segname(), new Segment(segment.vmaddr(), segment.vmsize(), segment.fileoff(), segment.filesize()), segment.initprot());
                    break;
                }
                case LOAD_DYLIB:
                    image.addNeeded((MachO.DylibCommand) command.body(), false, false);
                    break;
                case LOAD_WEAK_DYLIB:
                    image.addNeeded((MachO.DylibCommand) command.body(), true, true);
                    break;
                case LOAD_UPWARD_DYLIB:
                    image.addNeeded((MachO.DylibCommand) command.body(), true, false);
                    break;
                case REEXPORT_DYLIB: {
                    MachO.DylibCommand dylibCommand = (MachO.DylibCommand) command.body();
                    image.ordinalList.add(dylibCommand.name());
                    image.exportDylibs.add(dylibCommand.name());
                    break;
                }
                case LAZY_LOAD_DYLIB:
                    image.ordinalList.add(((MachO.DylibCommand) command.body()).name());
                    break;
                case SYMTAB:
                    image.symtabCommand = (MachO.SymtabCommand) command.body();
                    break;
                case DYSYMTAB:
                    image.dysymtabCommand = (MachO.DysymtabCommand) command.body();
                    break;
                case MAIN:
                    image.entryPointCommand = (MachO.EntryPointCommand) command.body();
                    break;
            }
        }
    }

    /**
     * Picks the unwind, the thread local and the ObjC sections out of a 64-bit segment.
     */
    private void scanSections(MappedImage image, MachO.SegmentCommand64 segment) {
        boolean isTextSeg = "__TEXT".equals(segment.segname());
        for (MachO.SegmentCommand64.Section64 section : segment.sections()) {
            String sectName = section.sectName();
            long type = section.flags() & SECTION_TYPE;
            if (type == S_THREAD_LOCAL_REGULAR || type == S_THREAD_LOCAL_ZEROFILL) {
                long begin = image.threadLocalSection == null ? section.addr() : image.threadLocalSection.addr;
                image.threadLocalSection = new Section(begin, section.addr() + section.size() - begin);
            }
            if (isTextSeg && "__eh_frame".equals(sectName)) {
                image.fEHFrameSection = new Section(section.addr(), section.size());
            } else if (isTextSeg && "__unwind_info".equals(sectName)) {
                image.fUnwindInfoSection = new Section(section.addr(), section.size());
            } else if (sectName.startsWith("__objc_")) {
                image.objcSections.put(sectName, section);
            } else {
                checkSection(image.dyId, segment.segname(), sectName);
            }
        }
    }

    /**
     * Maps a segment of the image; __PAGEZERO and an empty segment only take their place among the regions.
     */
    void mapSegment(MappedImage image, String segname, Segment segment, MachO.VmProt initprot) {
        image.segments.add(segment);
        long begin = image.loadBase + segment.vmAddr;
        if ("__PAGEZERO".equals(segname)) {
            image.regions.add(new MemRegion(begin, begin, begin + segment.vmSize, 0, image.libraryFile, segment.vmAddr));
            return;
        }
        if (segment.vmSize == 0) {
            image.regions.add(new MemRegion(begin, begin, begin, 0, image.libraryFile, segment.vmAddr));
            return;
        }
        int prot = getProtection(initprot);
        if (prot == UnicornConst.UC_PROT_NONE) {
            prot = UnicornConst.UC_PROT_ALL;
        }
        if (image.machHeader == -1 && "__TEXT".equals(segname)) {
            image.machHeader = begin;
        }
        Alignment alignment = this.mem_map(begin, segment.vmSize, prot, image.dyId, emulator.getPageSize());
        if (log.isDebugEnabled()) {
            log.debug("mem_map address=0x{}, size=0x{}", Long.toHexString(alignment.address), Long.toHexString(alignment.size));
        }
        write_mem((int) segment.fileOffset, (int) segment.fileSize, begin, image.buffer);
        image.regions.add(new MemRegion(begin, alignment.address, alignment.address + alignment.size, prot, image.libraryFile, segment.vmAddr));
    }

    /**
     * Loads the libraries the image re-exports, without their own dependencies.
     */
    final Map<String, Module> loadExportModules(Logger log, LibraryFile libraryFile, String dyId, List<String> exportDylibs,
                                                  Set<RunPath> runPaths) throws IOException {
        Map<String, Module> exportModules = new LinkedHashMap<>();
        for (String neededLibrary : exportDylibs) {
            if (log.isDebugEnabled()) {
                log.debug("{} need export dependency {}", dyId, neededLibrary);
            }

            MachOModule loaded = modules.get(FilenameUtils.getName(neededLibrary));
            if (loaded != null) {
                loaded.addReferenceCount();
                exportModules.put(FilenameUtils.getBaseName(loaded.name), loaded);
                continue;
            }
            LibraryFile neededLibraryFile = resolveLibrary(libraryFile, neededLibrary, runPaths);
            if (neededLibraryFile != null) {
                MachOModule needed = loadInternalPhase(neededLibraryFile, false, false, runPaths);
                needed.addReferenceCount();
                exportModules.put(FilenameUtils.getBaseName(needed.name), needed);
            } else if (log.isDebugEnabled()) {
                log.debug("{} load export dependency {} failed", dyId, neededLibrary);
            }
        }
        return exportModules;
    }

    /** The images whose needed libraries are being loaded, and which are no modules yet. */
    private final Set<String> waitingForLibraries = new HashSet<>();

    /**
     * Loads the libraries the image needs into neededLibraries, and gives the upward ones, which load lazily. One that needs the
     * image itself is upward too, however it is linked.
     */
    List<NeedLibrary> loadNeededLibraries(Logger log, LibraryFile libraryFile, String dyId, List<NeedLibrary> neededList,
                                                  Set<RunPath> runPaths, Map<String, Module> neededLibraries) throws IOException {
        List<NeedLibrary> lazyLoadNeededList = new ArrayList<>();
        waitingForLibraries.add(dyId);
        for (NeedLibrary library : neededList) {
            String neededLibrary = library.path;
            if (log.isDebugEnabled()) {
                log.debug("{} need dependency {}", dyId, neededLibrary);
            }

            MachOModule loaded = modules.get(FilenameUtils.getName(neededLibrary));
            if (loaded != null) {
                loaded.addReferenceCount();
                neededLibraries.put(FilenameUtils.getBaseName(loaded.name), loaded);
                continue;
            }
            if (library.upward || waitingForLibraries.contains(FilenameUtils.getName(neededLibrary))) {
                lazyLoadNeededList.add(new NeedLibrary(neededLibrary, true, library.weak));
                continue;
            }
            LibraryFile neededLibraryFile = resolveLibrary(libraryFile, neededLibrary, runPaths);
            if (neededLibraryFile != null) {
                MachOModule needed = loadInternalPhase(neededLibraryFile, true, false, runPaths);
                needed.addReferenceCount();
                neededLibraries.put(FilenameUtils.getBaseName(needed.name), needed);
            } else if (!library.weak) {
                if ("/usr/lib/libnetwork.dylib".equals(neededLibrary)) {
                    continue;
                }
                log.info("Module \"{}\" load dependency \"{}\" failed: rpath={}", dyId, neededLibrary, runPaths);
            }
        }
        waitingForLibraries.remove(dyId);
        return lazyLoadNeededList;
    }

    /**
     * Makes the module known to the loader, to the modules loaded before it and to the module it is a sub client of.
     */
    final void addModule(MachOModule module, ImageLayout layout, boolean isExecutable) {
        if (isExecutable) {
            setExecuteModule(module);
        }
        modules.put(module.name, module);
        path_modules.put(layout.dylibPath, module);
        if (layout.installPath != null) { // what the libraries that need it name, wherever it was loaded from
            path_modules.put(layout.installPath, module);
        }
        for (MachOModule mm : modules.values()) {
            mm.onLoadNewModule(module);
        }
        if (layout.subModule != null) {
            layout.subModule.exportModules.put(FilenameUtils.getBaseName(module.name), module);
        }

        if (maxDylibName == null || module.name.length() > maxDylibName.length()) {
            maxDylibName = module.name;
        }
        if (module.size > maxSizeOfDylib) {
            maxSizeOfDylib = module.size;
        }
        resolveLazyLoadNeeded();
    }

    /**
     * Moves each library a module waits for lazily, once loaded, to the needed or the upward libraries of that module.
     */
    private void resolveLazyLoadNeeded() {
        for (MachOModule export : modules.values()) {
            for (Iterator<NeedLibrary> iterator = export.lazyLoadNeededList.iterator(); iterator.hasNext(); ) {
                NeedLibrary library = iterator.next();
                MachOModule loaded = modules.get(FilenameUtils.getName(library.path));
                if (loaded != null) {
                    export.addDependency(library, loaded);
                    iterator.remove();
                }
            }
        }
    }

    /**
     * Loads the libraries that the modules wait for, and those that these wait for in turn.
     */
    private void loadLazyLibraries() throws IOException {
        resolveLazyLoadNeeded();
        boolean loading = true;
        while (loading) {
            loading = false;
            for (MachOModule export : modules.values().toArray(new MachOModule[0])) {
                while (!export.lazyLoadNeededList.isEmpty()) {
                    NeedLibrary library = export.lazyLoadNeededList.remove(0);
                    if (log.isDebugEnabled()) {
                        log.debug("{} need dependency {}", export.getPath(), library.path);
                    }
                    LibraryFile libraryFile = resolveLibrary(export.getLibraryFile(), library.path, export.runPaths);
                    if (libraryFile != null) {
                        MachOModule needed = loadInternalPhase(libraryFile, true, false, export.runPaths);
                        needed.addReferenceCount();
                        export.addDependency(library, needed);
                        loading = true;
                    } else if (!library.weak) {
                        log.info("{} load NOT weak dependency {} failed", export.getPath(), library.path);
                    }
                }
            }
        }
    }

    /**
     * Picks up what the loader uses of the system libraries.
     */
    final void onSystemModuleLoaded(MachOModule module) {
        if ("libsystem_malloc.dylib".equals(module.name)) {
            malloc = module.findSymbolByName("_malloc", false);
            free = module.findSymbolByName("_free", false);
        } else if ("Foundation".equals(module.name)) {
            hookNSSetLogCStringFunction(module);
        }
    }

    private void hookNSSetLogCStringFunction(MachOModule foundation) {
        Symbol _NSSetLogCStringFunction = foundation.findSymbolByName("__NSSetLogCStringFunction", false);
        if (_NSSetLogCStringFunction == null) {
            throw new IllegalStateException("__NSSetLogCStringFunction is null");
        }
        Svc svc = emulator.is32Bit() ? new ArmHook() {
            @Override
            protected HookStatus hook(Emulator<?> emulator) {
                Arm32RegisterContext context = emulator.getContext();
                Pointer message = context.getR0Pointer();
                int length = context.getR1Int();
                boolean withSysLogBanner = context.getR2Int() != 0;
                __NSSetLogCStringFunction(message, length, withSysLogBanner);
                return HookStatus.LR(emulator, 0);
            }
        } : new Arm64Hook() {
            @Override
            protected HookStatus hook(Emulator<?> emulator) {
                Arm64RegisterContext context = emulator.getContext();
                Pointer message = context.getXPointer(0);
                int length = context.getXInt(1);
                boolean withSysLogBanner = context.getXInt(2) != 0;
                __NSSetLogCStringFunction(message, length, withSysLogBanner);
                return HookStatus.LR(emulator, 0);
            }
        };
        _NSSetLogCStringFunction.call(emulator, emulator.getSvcMemory().registerSvc(svc));
    }

    /**
     * @return null if there is none
     */
    LibraryFile findSystemLibrary(String path) {
        return libraryResolver == null ? null : libraryResolver.resolveLibrary(emulator, path);
    }

    private LibraryFile resolveLibrary(LibraryFile libraryFile, String neededLibrary, Collection<RunPath> runPaths) throws IOException {
        if (!RunPath.isRelativeTo(neededLibrary)) {
            LibraryFile neededLibraryFile = libraryFile.resolveLibrary(emulator, neededLibrary);
            return neededLibraryFile == null ? findSystemLibrary(neededLibrary) : neededLibraryFile;
        } else {
            List<RunPath> runPathList = new ArrayList<>(runPaths);
            Collections.reverse(runPathList);
            for (RunPath runPath : runPathList) {
                LibraryFile neededLibraryFile = runPath.resolveLibrary(emulator, neededLibrary);
                if (neededLibraryFile == null) {
                    neededLibraryFile = findSystemLibrary(runPath.expand(neededLibrary));
                }
                if (neededLibraryFile != null) {
                    return neededLibraryFile;
                }
            }
            return RunPath.besides(libraryFile).resolveLibrary(emulator, neededLibrary);
        }
    }

    private void __NSSetLogCStringFunction(Pointer message, int length, boolean withSysLogBanner) {
        byte[] data = message.getByteArray(0, length);
        String str = new String(data, StandardCharsets.UTF_8);
        boolean print = true;
        if (libraryResolver instanceof NSLogListener) {
            NSLogListener listener = (NSLogListener) libraryResolver;
            print = listener.onLog(str);
        }
        if (print) {
            if (withSysLogBanner) {
                System.err.println("NSLog: " + str);
            } else {
                System.out.println("NSLog: " + str);
            }
        }
    }

    private void checkSection(String dyId, String segName, String sectName) {
        // __OBJC need fNotifyObjC = true
        if (log.isDebugEnabled()) {
            log.debug("checkSection name={}, dyId={}, segName={}", sectName, dyId, segName);
        }
    }

    private void processRebase(Logger log, MachOModule module) {
        MachO.DyldInfoCommand dyldInfoCommand = module.dyldInfoCommand;
        if (dyldInfoCommand == null) {
            MachO.LinkeditDataCommand chainedFixups = module.chainedFixups;
            if (chainedFixups == null) {
                return;
            }
            ByteBuffer buffer = module.buffer.duplicate();
            buffer.limit((int) (chainedFixups.dataOff() + chainedFixups.dataSize()));
            buffer.position((int) chainedFixups.dataOff()); // dyld_chained_fixups_header
            try (ByteBufferKaitaiStream io = new ByteBufferKaitaiStream(buffer.slice())) {
                fixupAllChainedFixups(io, module, chainedFixups);
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
            return;
        }

        if (dyldInfoCommand.rebaseSize() > 0) {
            ByteBuffer buffer = module.buffer.duplicate();
            buffer.limit((int) (dyldInfoCommand.rebaseOff() + dyldInfoCommand.rebaseSize()));
            buffer.position((int) dyldInfoCommand.rebaseOff());
            rebase(log, buffer.slice(), module);
        }
    }

    private void fixupAllChainedFixups(ByteBufferKaitaiStream io, MachOModule mm, MachO.LinkeditDataCommand chainedFixups) {
        long fixups_version = io.readU4le();
        long starts_offset = io.readU4le(); // offset of dyld_chained_starts_in_image in chain_data
        long imports_offset = io.readU4le(); // offset of imports table in chain_data
        long symbols_offset = io.readU4le(); // offset of symbol strings in chain_data
        int imports_count = (int) io.readU4le(); // number of imported symbol names
        int imports_format = (int) io.readU4le(); // DYLD_CHAINED_IMPORT*
        long symbols_format = io.readU4le(); // 0 => uncompressed, 1 => zlib compressed
        if (fixups_version != 0) {
            throw new IllegalStateException("chained fixups, unknown header version");
        }
        if (starts_offset >= io.size()) {
            throw new IllegalStateException("chained fixups, starts_offset exceeds LC_DYLD_CHAINED_FIXUPS size");
        }
        if (imports_offset >= io.size()) {
            throw new IllegalStateException("chained fixups, imports_offset exceeds LC_DYLD_CHAINED_FIXUPS size");
        }

        ByteBuffer buffer = mm.buffer.duplicate();
        buffer.limit((int) (chainedFixups.dataOff() + chainedFixups.dataSize()));
        buffer.position((int) (chainedFixups.dataOff() + symbols_offset)); // symbolsPool
        try (ByteBufferKaitaiStream symbolsPool = new ByteBufferKaitaiStream(buffer.slice())) {
            long formatEntrySize;
            /*
             * http://localhost:8080/source/xref/dyld/common/MachOAnalyzer.cpp#2814
             * http://localhost:8080/source/xref/dyld/common/MachOAnalyzer.cpp#5778
             */
            List<FixupChains.BindTarget> bindTargets = new ArrayList<>(imports_count);
            switch (imports_format) {
                case FixupChains.DYLD_CHAINED_IMPORT:
                    /*
                     * struct dyld_chained_import {
                     *     uint32_t    lib_ordinal :  8,
                     *                 weak_import :  1,
                     *                 name_offset : 23;
                     * };
                     */
                    formatEntrySize = 4;
                    io.seek(imports_offset);
                    for (int i = 0; i < imports_count; i++) {
                        long raw32 = io.readU4le();
                        int lib_ordinal = (int) (raw32 & 0xff);
                        raw32 >>>= 8;
                        boolean weak_import = (raw32 & 1) != 0;
                        int name_offset = (int) (raw32 >>> 1);
                        if (lib_ordinal > 0xf0) {
                            lib_ordinal = (byte) lib_ordinal;
                        }
                        bindTargets.add(new FixupChains.dyld_chained_import_addend64(lib_ordinal, weak_import, name_offset, 0L));
                    }
                    break;
                case FixupChains.DYLD_CHAINED_IMPORT_ADDEND: {
                    /*
                     * struct dyld_chained_import_addend {
                     *     uint32_t    lib_ordinal :  8,
                     *                 weak_import :  1,
                     *                 name_offset : 23;
                     *     int32_t     addend;
                     * };
                     */
                    formatEntrySize = 8;
                    io.seek(imports_offset);
                    for (int i = 0; i < imports_count; i++) {
                        long raw32 = io.readU4le();
                        int lib_ordinal = (int) (raw32 & 0xff);
                        raw32 >>>= 8;
                        boolean weak_import = (raw32 & 1) != 0;
                        int name_offset = (int) (raw32 >>> 1);
                        long addend = io.readS4le();
                        if (lib_ordinal > 0xf0) {
                            lib_ordinal = (byte) lib_ordinal;
                        }
                        bindTargets.add(new FixupChains.dyld_chained_import_addend64(lib_ordinal, weak_import, name_offset, addend));
                    }
                    break;
                }
                case FixupChains.DYLD_CHAINED_IMPORT_ADDEND64:
                    /*
                     * struct dyld_chained_import_addend64 {
                     *     uint64_t    lib_ordinal : 16,
                     *                 weak_import :  1,
                     *                 reserved    : 15,
                     *                 name_offset : 32;
                     *     uint64_t    addend;
                     * };
                     */
                    formatEntrySize = 16;
                    io.seek(imports_offset);
                    for (int i = 0; i < imports_count; i++) {
                        long raw64 = io.readU8le();
                        int lib_ordinal = (int) (raw64 & 0xffff);
                        raw64 >>>= 16;
                        boolean weak_import = (raw64 & 1) != 0;
                        int name_offset = (int) (raw64 >>> 16);
                        long addend = io.readU8le();
                        if (lib_ordinal > 0xfff0) {
                            lib_ordinal = (short) lib_ordinal;
                        }
                        bindTargets.add(new FixupChains.dyld_chained_import_addend64(lib_ordinal, weak_import, name_offset, addend));
                    }
                    break;
                default:
                    throw new IllegalStateException("chained fixups, unknown imports_format");
            }
            if (FixupChains.greaterThanAddOrOverflow(imports_offset, (formatEntrySize * imports_count), symbols_offset)) {
                throw new IllegalStateException("chained fixups, imports array overlaps symbols");
            }
            if (symbols_format != 0) {
                throw new IllegalStateException("chained fixups, symbols_format unknown");
            }

            io.seek(starts_offset); // dyld_chained_starts_in_image
            int seg_count = (int) io.readU4le();
            if (seg_count != mm.segments.length) {
                if (seg_count > mm.segments.length) {
                    throw new IllegalStateException("chained fixups, seg_count exceeds number of segments");
                }

                // We can have fewer segments than the count, so long as those we are missing have no relocs
                int numNoRelocSegments = 0;
                int numExtraSegments = mm.segments.length - seg_count;
                for (Segment segment : mm.segments) {
                    if (segment.vmSize == 0) {
                        ++numNoRelocSegments;
                    }
                }
                if (numNoRelocSegments != numExtraSegments) {
                    throw new IllegalStateException("chained fixups, seg_count does not match number of segments");
                }
            }
            long[] seg_info_offset = new long[seg_count];
            for (int i = 0; i < seg_count; i++) {
                seg_info_offset[i] = io.readU4le();
            }
            int pointer_format_for_all = -1;
            long maxValidPointerSeen = 0;
            for (int i = 0; i < seg_info_offset.length; i++) {
                long offset = seg_info_offset[i];
                if (offset == 0) {
                    continue;
                }
                io.seek(starts_offset + offset); // dyld_chained_starts_in_segment
                long size = io.readU4le(); // size of this (amount kernel needs to copy)
                if (offset + size > imports_offset) { // endOfStarts
                    throw new IllegalStateException(String.format("chained fixups, dyld_chained_starts_in_segment for segment #%d overruns imports table", i));
                }
                int page_size = io.readU2le(); // 0x1000 or 0x4000
                if ((page_size != 0x1000) && (page_size != 0x4000)) {
                    throw new IllegalStateException(String.format("chained fixups, page_size not 4KB or 16KB in segment #%d", i));
                }
                int pointer_format = io.readU2le(); // DYLD_CHAINED_PTR_*
                if (pointer_format > 12) {
                    throw new IllegalStateException(String.format("chained fixups, unknown pointer_format in segment #%d", i));
                }
                if (pointer_format_for_all == -1) {
                    pointer_format_for_all = pointer_format;
                }
                if (pointer_format != pointer_format_for_all) {
                    throw new IllegalStateException(String.format("chained fixups, pointer_format not same for all segments %d and %d", pointer_format, pointer_format_for_all));
                }
                long segment_offset = io.readU8le(); // offset in memory to start of segment
                if (segment_offset != (mm.segments[i].vmAddr - mm.machHeader) && segment_offset != mm.segments[i].vmAddr) {
                    throw new IllegalStateException(String.format("chained fixups, segment_offset does not match vmaddr from LC_SEGMENT in segment #%d", i));
                }
                long max_valid_pointer = io.readU4le(); // for 32-bit OS, any value beyond this is not a pointer
                if (max_valid_pointer != 0) {
                    if (maxValidPointerSeen == 0) {
                        // record max_valid_pointer values seen
                        maxValidPointerSeen = max_valid_pointer;
                    } else if (maxValidPointerSeen != max_valid_pointer) {
                        throw new IllegalStateException("chained fixups, different max_valid_pointer values seen in different segments");
                    }
                }
                int page_count = io.readU2le(); // how many pages are in array
                if (page_count == 0) {
                    continue;
                }
                for (long pageIndex = 0; pageIndex < page_count; pageIndex++) {
                    int offsetInPage = io.readU2le(); // each entry is offset in each page of first element in chain or DYLD_CHAINED_PTR_START_NONE if no fixups on page
                    if (offsetInPage == FixupChains.DYLD_CHAINED_PTR_START_NONE) {
                        continue;
                    }
                    if ((offsetInPage & FixupChains.DYLD_CHAINED_PTR_START_MULTI) != 0) {
                        throw new UnsupportedOperationException("DYLD_CHAINED_PTR_START_MULTI");
                    } else if (offsetInPage > page_size) {
                        throw new IllegalStateException(String.format("chained fixups, in segment #%d page_start[%d]=0x%04X exceeds page size", i, pageIndex, offsetInPage));
                    }

                    // one chain per page
                    Pointer pageContentStart = UnidbgPointer.pointer(emulator, mm.machHeader + segment_offset + (pageIndex * page_size));
                    assert pageContentStart != null;
                    Pointer chain = pageContentStart.share(offsetInPage);
                    walkChain(mm, chain, pointer_format, bindTargets, symbolsPool);
                }
            }

            if (imports_count != 0) {
                int maxBindOrdinal = 0;
                switch (pointer_format_for_all) {
                    case FixupChains.DYLD_CHAINED_PTR_32:
                        maxBindOrdinal = 0x0fffff; // 20-bits
                        break;
                    case FixupChains.DYLD_CHAINED_PTR_ARM64E:
                    case FixupChains.DYLD_CHAINED_PTR_ARM64E_USERLAND:
                    case FixupChains.DYLD_CHAINED_PTR_ARM64E_OFFSET:
                        maxBindOrdinal = 0x00ffff; // 16-bits
                        break;
                    case FixupChains.DYLD_CHAINED_PTR_64:
                    case FixupChains.DYLD_CHAINED_PTR_64_OFFSET:
                    case FixupChains.DYLD_CHAINED_PTR_ARM64E_USERLAND24:
                        maxBindOrdinal = 0xFFFFFF; // 24 bits
                        break;
                }
                if (imports_count >= maxBindOrdinal) {
                    throw new IllegalStateException(String.format("chained fixups, imports_count (%d) exceeds max of %d", imports_count, maxBindOrdinal));
                }
            }
            if (maxValidPointerSeen != 0) {
                Segment segment = mm.segments[mm.segments.length - 1];
                long lastSegmentLastVMAddr = segment.vmAddr + segment.vmSize;
                if (maxValidPointerSeen < lastSegmentLastVMAddr) {
                    throw new IllegalStateException("chained fixups, max_valid_pointer too small for image");
                }
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * See <a href="https://github.com/apple-oss-distributions/dyld/blob/main/common/MachOLoaded.cpp">walkChain of dyld</a>
     */
    private void walkChain(MachOModule mm, Pointer chain, final int pointer_format, List<FixupChains.BindTarget> bindTargets, ByteBufferKaitaiStream symbolsPool) {
        Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + mm.name);
        boolean chainEnd = false;
        while (!chainEnd) {
            long raw64 = chain.getLong(0);
            log.trace("handleChain: {}, pointer_format={}, raw64=0x{}", chain, pointer_format, Long.toHexString(raw64));
            FixupChains.handleChain(emulator, mm, hookListeners, pointer_format, chain, raw64, bindTargets, symbolsPool);
            switch (pointer_format) {
                case FixupChains.DYLD_CHAINED_PTR_ARM64E:
                case FixupChains.DYLD_CHAINED_PTR_ARM64E_USERLAND24: {
                    // next: 11 bits at bit 51, an 8-byte stride
                    int next = (int) ((raw64 >>> 51) & 0x7ff);
                    if (next == 0) {
                        chainEnd = true;
                    } else {
                        chain = chain.share(next * 8L);
                    }
                    break;
                }
                case FixupChains.DYLD_CHAINED_PTR_64:
                case FixupChains.DYLD_CHAINED_PTR_64_OFFSET:
                    int next = (int) ((raw64 >> 51) & 0xfff);
                    if (next == 0) {
                        chainEnd = true;
                    } else {
                        chain = chain.share(next * 4);
                    }
                    break;
                default:
                    throw new UnsupportedOperationException("pointer_format=" + pointer_format);
            }
        }
    }

    private void rebase(Logger log, ByteBuffer buffer, MachOModule module) {
        final List<MemRegion> regions = module.getRegions();
        int type = 0;
        int segmentIndex;
        long address = module.base;
        long segmentEndAddress = module.base + module.size;
        int count;
        int skip;
        boolean done = false;
        while (!done && buffer.hasRemaining()) {
            int b = buffer.get() & 0xff;
            int immediate = b & REBASE_IMMEDIATE_MASK;
            int opcode = b & REBASE_OPCODE_MASK;
            switch (opcode) {
                case REBASE_OPCODE_DONE:
                    done = true;
                    break;
                case REBASE_OPCODE_SET_TYPE_IMM:
                    type = immediate;
                    break;
                case REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                    segmentIndex = immediate;
                    if (segmentIndex >= regions.size()) {
                        throw new IllegalStateException(String.format("REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB has segment %d which is too large (0..%d)", segmentIndex, regions.size() - 1));
                    }
                    MemRegion region = regions.get(segmentIndex);
                    address = region.begin + Utils.readULEB128(buffer).longValue();
                    segmentEndAddress = region.end;
                    break;
                case REBASE_OPCODE_ADD_ADDR_ULEB:
                    address += Utils.readULEB128(buffer).longValue();
                    break;
                case REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
                    address += ((long) immediate * emulator.getPointerSize());
                    break;
                case REBASE_OPCODE_DO_REBASE_IMM_TIMES:
                    for (int i = 0; i < immediate; i++) {
                        if (address >= segmentEndAddress) {
                            throw new IllegalStateException();
                        }
                        rebaseAt(log, type, address, module);
                        address += emulator.getPointerSize();
                    }
                    break;
                case REBASE_OPCODE_DO_REBASE_ULEB_TIMES:
                    count = Utils.readULEB128(buffer).intValue();
                    for (int i = 0; i < count; i++) {
                        if (address >= segmentEndAddress) {
                            throw new IllegalStateException();
                        }
                        rebaseAt(log, type, address, module);
                        address += emulator.getPointerSize();
                    }
                    break;
                case REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    rebaseAt(log, type, address, module);
                    address += (Utils.readULEB128(buffer).longValue() + emulator.getPointerSize());
                    break;
                case REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
                    count = Utils.readULEB128(buffer).intValue();
                    skip = Utils.readULEB128(buffer).intValue();
                    for (int i = 0; i < count; i++) {
                        if (address >= segmentEndAddress) {
                            throw new IllegalStateException();
                        }
                        rebaseAt(log, type, address, module);
                        address += (skip + emulator.getPointerSize());
                    }
                    break;
                default:
                    throw new IllegalStateException("bad rebase opcode=0x" + Integer.toHexString(opcode));
            }
        }
    }

    private void rebaseAt(Logger log, int type, long address, Module module) {
        Pointer pointer = UnidbgPointer.pointer(emulator, address);
        if (pointer == null) {
            throw new IllegalStateException();
        }
        Pointer newPointer = pointer.getPointer(0);
        Pointer old = newPointer;
        if (newPointer == null) {
            newPointer = UnidbgPointer.pointer(emulator, module.base);
        } else {
            newPointer = newPointer.share(module.base);
        }
        if (log.isTraceEnabled()) {
            log.trace("rebaseAt type={}, address=0x{}, module={}, old={}, new={}", type, Long.toHexString(address - module.base), module.name, old, newPointer);
        }
        switch (type) {
            case REBASE_TYPE_POINTER:
            case REBASE_TYPE_TEXT_ABSOLUTE32:
                pointer.setPointer(0, newPointer);
                break;
            default:
                throw new IllegalStateException("bad rebase type " + type);
        }
    }

    private void bindLocalRelocations(MachOModule module) {
        MachO.DysymtabCommand dysymtabCommand = module.dysymtabCommand;
        if (dysymtabCommand.nLocRel() <= 0) {
            return;
        }

        ByteBuffer buffer = module.buffer.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        buffer.limit((int) (dysymtabCommand.locRelOff() + dysymtabCommand.nLocRel() * 8));
        buffer.position((int) dysymtabCommand.locRelOff());
        ByteBuffer slice = buffer.slice();
        slice.order(ByteOrder.LITTLE_ENDIAN);

        Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + module.name);

        for (int i = 0; i < dysymtabCommand.nLocRel(); i++) {
            Relocation relocation = Relocation.create(slice);
            if (relocation.pcRel || relocation.extern || relocation.scattered ||
                    relocation.length != (emulator.is64Bit() ? 3 : 2) ||
                    relocation.type != ARM_RELOC_VANILLA) {
                throw new IllegalStateException("Unexpected relocation found.");
            }

            buffer.limit(relocation.address + emulator.getPointerSize());
            buffer.position(relocation.address);
            long target = emulator.is64Bit() ? buffer.getLong() : buffer.getInt();
            Pointer pointer = UnidbgPointer.pointer(emulator, module.base + relocation.address);
            if (pointer == null) {
                throw new IllegalStateException();
            }
            pointer.setPointer(0, UnidbgPointer.pointer(emulator, module.base + target));
            if (log.isDebugEnabled()) {
                log.debug("bindLocalRelocations address=0x{}, symbolNum=0x{}, target=0x{}", Integer.toHexString(relocation.address), Integer.toHexString(relocation.symbolNum), Long.toHexString(target));
            }
        }
    }

    private void bindExternalRelocations(MachOModule module) {
        MachO.DysymtabCommand dysymtabCommand = module.dysymtabCommand;
        if (dysymtabCommand.nExtRel() <= 0) {
            return;
        }

        ByteBuffer buffer = module.buffer.duplicate();
        buffer.limit((int) (dysymtabCommand.extRelOff() + dysymtabCommand.nExtRel() * 8));
        buffer.position((int) dysymtabCommand.extRelOff());
        ByteBuffer slice = buffer.slice();
        slice.order(ByteOrder.LITTLE_ENDIAN);

        Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + module.name);

        for (int i = 0; i < dysymtabCommand.nExtRel(); i++) {
            Relocation relocation = Relocation.create(slice);
            if (relocation.pcRel || !relocation.extern || relocation.scattered ||
                    relocation.length != (emulator.is64Bit() ? 3 : 2) ||
                    relocation.type != ARM_RELOC_VANILLA) {
                throw new IllegalStateException("Unexpected relocation found.");
            }

            MachOSymbol symbol = module.getSymbolByIndex(relocation.symbolNum);
            Pointer pointer = UnidbgPointer.pointer(emulator, module.base + relocation.address);
            if (pointer == null) {
                throw new IllegalStateException();
            }

            boolean isWeakRef = symbol.isWeakReference();
            long address = resolveSymbol(module, symbol);

            if (address == 0L) {
                if (isWeakRef) {
                    log.debug("bindExternalRelocations failed symbol={}, isWeakRef=true", symbol);
                    pointer.setPointer(0, null);
                } else {
                    log.warn("bindExternalRelocations failed symbol={}, isWeakRef=false", symbol);
                    module.addNotBoundSymbol(symbol.getName());
                }
            } else {
                pointer.setPointer(0, UnidbgPointer.pointer(emulator, address));
                if (log.isDebugEnabled()) {
                    log.debug("bindExternalRelocations address=0x{}, symbolNum=0x{}, symbolName={}", Long.toHexString(relocation.address), Integer.toHexString(relocation.symbolNum), symbol.getName());
                }
            }
        }
    }

    private long resolveSymbol(MachOModule module, MachOSymbol symbol) {
        int libraryOrdinal = symbol.getLibraryOrdinal();
        Symbol replace = null;
        if (libraryOrdinal == BIND_SPECIAL_DYLIB_SELF) {
            replace = module.findSymbolByName(symbol.getName(), false);
        } else if (libraryOrdinal <= module.ordinalList.size()) {
            String path = module.ordinalList.get(libraryOrdinal - 1);
            MachOModule targetImage = this.modules.get(FilenameUtils.getName(path));
            if (targetImage != null) {
                replace = findSymbolInternal(targetImage, symbol.getName());
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("resolveSymbol libraryOrdinal={}, path={}", libraryOrdinal, path);
                }
            }
        } else {
            throw new IllegalStateException(String.format("bad mach-o binary, library ordinal (%d) too big (max %d) for symbol %s in %s", libraryOrdinal, module.ordinalList.size(), symbol.getName(), module.getPath()));
        }

        long address = replace == null ? 0L : replace.getAddress();
        for (HookListener listener : hookListeners) {
            long hook = listener.hook(emulator.getSvcMemory(), replace == null ? module.name : replace.getModuleName(), symbol.getName(), address);
            if (hook > 0) {
                address = hook;
                break;
            }
        }
        return address;
    }

    private Pointer dyldLazyBinder;
    private Pointer dyldFuncLookup;

    private void setupLazyPointerHandler(MachOModule module) {
        if (module.lazyPointerProcessed) {
            return;
        }
        module.lazyPointerProcessed = true;

        if (module.isVirtual()) { // virtual module
            return;
        }

        for (MachO.LoadCommand command : module.machO.loadCommands()) {
            switch (command.type()) {
                case SEGMENT:
                    MachO.SegmentCommand segmentCommand = (MachO.SegmentCommand) command.body();
                    if ("__DATA".equals(segmentCommand.segname())) {
                        for (MachO.SegmentCommand.Section section : segmentCommand.sections()) {
                            if ("__dyld".equals(section.sectName())) {
                                Pointer dd = UnidbgPointer.pointer(emulator, module.base + section.addr());
                                if (dyldLazyBinder == null) {
                                    dyldLazyBinder = emulator.getSvcMemory().registerSvc(new ArmSvc() {
                                        @Override
                                        public long handle(Emulator<?> emulator) {
                                            return ((Dyld) emulator.getDlfcn())._stub_binding_helper();
                                        }
                                    });
                                }
                                if (dyldFuncLookup == null) {
                                    dyldFuncLookup = emulator.getSvcMemory().registerSvc(new ArmSvc() {
                                        @Override
                                        public long handle(Emulator<?> emulator) {
                                            String name = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R0).getString(0);
                                            Pointer address = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
                                            return ((Dyld) emulator.getDlfcn())._dyld_func_lookup(emulator, name, address);
                                        }
                                    });
                                }
                                if (dd != null) {
                                    dd.setPointer(0, dyldLazyBinder);
                                    dd.setPointer(emulator.getPointerSize(), dyldFuncLookup);
                                }
                            }
                        }
                    }
                    break;
                case SEGMENT_64:
                    MachO.SegmentCommand64 segmentCommand64 = (MachO.SegmentCommand64) command.body();
                    if (segmentCommand64.segname().startsWith("__DATA") || "__TPRO_CONST".equals(segmentCommand64.segname())) { // iOS 12 has it in __DATA_DIRTY
                        for (MachO.SegmentCommand64.Section64 section : segmentCommand64.sections()) {
                            if ("__dyld".equals(section.sectName())) {
                                Pointer dd = UnidbgPointer.pointer(emulator, module.base + section.addr());
                                if (dyldLazyBinder == null) {
                                    dyldLazyBinder = emulator.getSvcMemory().registerSvc(new Arm64Svc() {
                                        @Override
                                        public long handle(Emulator<?> emulator) {
                                            return ((Dyld) emulator.getDlfcn())._stub_binding_helper();
                                        }
                                    });
                                }
                                if (dyldFuncLookup == null) {
                                    dyldFuncLookup = emulator.getSvcMemory().registerSvc(new Arm64Svc() {
                                        @Override
                                        public long handle(Emulator<?> emulator) {
                                            String name = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0).getString(0);
                                            Pointer address = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X1);
                                            return ((Dyld) emulator.getDlfcn())._dyld_func_lookup(emulator, name, address);
                                        }
                                    });
                                }
                                if (dd != null) {
                                    dd.setPointer(0, dyldLazyBinder);
                                    dd.setPointer(emulator.getPointerSize(), dyldFuncLookup);
                                }
                            } else if ("__dyld4".equals(section.sectName()) || "__dyld_apis".equals(section.sectName())) { // of the shared cache since iOS 15 and iOS 18
                                ((SharedCacheDyld4) emulator.getDlfcn()).connect(UnidbgPointer.pointer(emulator, module.base + section.addr()));
                            }
                        }
                    }
                    break;
            }
        }
    }

    private void bindIndirectSymbolPointers(MachOModule module) {
        if (module.indirectSymbolBound) {
            return;
        }
        module.indirectSymbolBound = true;

        if (module.chainedFixups != null) {
            return;
        }

        MachO.DysymtabCommand dysymtabCommand = module.dysymtabCommand;
        if (dysymtabCommand == null) { // virtual module
            return;
        }

        List<Long> indirectTable = dysymtabCommand.indirectSymbols();
        MachO.DyldInfoCommand dyldInfoCommand = module.dyldInfoCommand;
        if (dyldInfoCommand == null) {
            bindLocalRelocations(module);

            boolean allSymbolBound = true;
            for (MachO.LoadCommand command : module.machO.loadCommands()) {
                switch (command.type()) {
                    case SEGMENT: {
                        MachO.SegmentCommand segmentCommand = (MachO.SegmentCommand) command.body();
                        for (MachO.SegmentCommand.Section section : segmentCommand.sections()) {
                            allSymbolBound = processSection(module, indirectTable, allSymbolBound, section.flags(), section.size(), section.addr(), section.reserved1());
                        }
                        break;
                    }
                    case SEGMENT_64: {
                        MachO.SegmentCommand64 segmentCommand = (MachO.SegmentCommand64) command.body();
                        for (MachO.SegmentCommand64.Section64 section : segmentCommand.sections()) {
                            allSymbolBound = processSection(module, indirectTable, allSymbolBound, section.flags(), section.size(), section.addr(), section.reserved1());
                        }
                        break;
                    }
                }
            }

            bindExternalRelocations(module);
        } else {
            if (dyldInfoCommand.bindSize() > 0) {
                ByteBuffer buffer = module.buffer.duplicate();
                buffer.limit((int) (dyldInfoCommand.bindOff() + dyldInfoCommand.bindSize()));
                buffer.position((int) dyldInfoCommand.bindOff());

                Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + module.name);
                if (!log.isDebugEnabled()) {
                    log = MachOLoader.log;
                }
                eachBind(log, buffer.slice(), module);
            }
        }
    }

    private boolean processSection(MachOModule module, List<Long> indirectTable, boolean allSymbolBound, long flags, long size, long addr, long reserved1) {
        Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + module.name);
        if (!log.isDebugEnabled()) {
            log = MachOLoader.log;
        }

        long type = flags & SECTION_TYPE;
        long elementCount = size / emulator.getPointerSize();

        if (type != S_NON_LAZY_SYMBOL_POINTERS && type != S_LAZY_SYMBOL_POINTERS) {
            return allSymbolBound;
        }

        long ptrToBind = addr;
        int indirectTableOffset = (int) reserved1;
        for (int i = 0; i < elementCount; i++, ptrToBind += emulator.getPointerSize()) {
            long symbolIndex = indirectTable.get(indirectTableOffset + i);
            if (symbolIndex == INDIRECT_SYMBOL_ABS) {
                continue; // do nothing since already has absolute address
            }
            if (symbolIndex == INDIRECT_SYMBOL_LOCAL) {
                UnidbgPointer pointer = UnidbgPointer.pointer(emulator, ptrToBind + module.base);
                if (pointer == null) {
                    throw new IllegalStateException("pointer is null");
                }
                Pointer newPointer = pointer.getPointer(0);
                if (newPointer == null) {
                    newPointer = UnidbgPointer.pointer(emulator, module.base);
                } else {
                    newPointer = newPointer.share(module.base);
                }
                if (log.isDebugEnabled()) {
                    log.debug("bindIndirectSymbolPointers pointer={}, newPointer={}", pointer, newPointer);
                }
                pointer.setPointer(0, newPointer);
                continue;
            }

            MachOSymbol symbol = module.getSymbolByIndex((int) symbolIndex);
            boolean isWeakRef = symbol.isWeakReference();
            long address = resolveSymbol(module, symbol);

            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, ptrToBind + module.base);
            if (pointer == null) {
                throw new IllegalStateException("pointer is null");
            }
            if (address == 0L) {
                if (log.isDebugEnabled()) {
                    log.debug("bindIndirectSymbolPointers symbol={}, isWeakRef={}", symbol, isWeakRef);
                }
                pointer.setPointer(0, null);
            } else {
                pointer.setPointer(0, UnidbgPointer.pointer(emulator, address));
                if (log.isDebugEnabled()) {
                    log.debug("bindIndirectSymbolPointers symbolIndex=0x{}, symbol={}, ptrToBind=0x{}", Long.toHexString(symbolIndex), symbol, Long.toHexString(ptrToBind));
                }
            }
        }
        return allSymbolBound;
    }

    private void eachBind(Logger log, ByteBuffer buffer, MachOModule module) {
        final List<MemRegion> regions = module.getRegions();
        int type = 0;
        int segmentIndex;
        long address = module.base;
        long segmentEndAddress = address + module.size;
        String symbolName = null;
        int symbolFlags = 0;
        int libraryOrdinal = 0;
        long addend = 0;
        int count;
        int skip;
        boolean done = false;
        while (!done && buffer.hasRemaining()) {
            int b = buffer.get() & 0xff;
            int immediate = b & BIND_IMMEDIATE_MASK;
            int opcode = b & BIND_OPCODE_MASK;
            switch (opcode) {
                case BIND_OPCODE_DONE:
                    done = true;
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
                    libraryOrdinal = immediate;
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                    libraryOrdinal = Utils.readULEB128(buffer).intValue();
                    break;
                case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
                    // the special ordinals are negative numbers
                    if ( immediate == 0 )
                        libraryOrdinal = 0;
                    else {
                        libraryOrdinal = BIND_OPCODE_MASK | immediate;
                    }
                    break;
                case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    while ((b = buffer.get()) != 0) {
                        baos.write(b);
                    }
                    symbolName = baos.toString();
                    symbolFlags = immediate;
                    break;
                case BIND_OPCODE_SET_TYPE_IMM:
                    type = immediate;
                    break;
                case BIND_OPCODE_SET_ADDEND_SLEB:
                    addend = Utils.readULEB128(buffer).longValue();
                    break;
                case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                    segmentIndex = immediate;
                    if (segmentIndex >= regions.size()) {
                        throw new IllegalStateException(String.format("BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB has segment %d which is too large (0..%d)", segmentIndex, regions.size() - 1));
                    }
                    MemRegion region = regions.get(segmentIndex);
                    address = region.begin + Utils.readULEB128(buffer).longValue();
                    segmentEndAddress = region.end;
                    break;
                case BIND_OPCODE_ADD_ADDR_ULEB:
                    address += Utils.readULEB128(buffer).longValue();
                    break;
                case BIND_OPCODE_DO_BIND:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    doBindAt(log, libraryOrdinal, type, address, symbolName, symbolFlags, addend, module);
                    address += emulator.getPointerSize();
                    break;
                case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    doBindAt(log, libraryOrdinal, type, address, symbolName, symbolFlags, addend, module);
                    address += (Utils.readULEB128(buffer).longValue() + emulator.getPointerSize());
                    break;
                case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    doBindAt(log, libraryOrdinal, type, address, symbolName, symbolFlags, addend, module);
                    address += ((long) immediate *emulator.getPointerSize() + emulator.getPointerSize());
                    break;
                case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
                    count = Utils.readULEB128(buffer).intValue();
                    skip = Utils.readULEB128(buffer).intValue();
                    for (int i = 0; i < count; i++) {
                        if (address >= segmentEndAddress) {
                            throw new IllegalStateException();
                        }
                        doBindAt(log, libraryOrdinal, type, address, symbolName, symbolFlags, addend, module);
                        address += (skip + emulator.getPointerSize());
                    }
                    break;
                default:
                    throw new IllegalStateException(String.format("bad bind opcode 0x%s in bind info", Integer.toHexString(opcode)));
            }
        }
    }

    private void doBindAt(Logger log, int libraryOrdinal, int type, long address, String symbolName, int symbolFlags, long addend, MachOModule module) {
        Pointer pointer = UnidbgPointer.pointer(emulator, address);
        if (pointer == null) {
            throw new IllegalStateException();
        }
//        libraryOrdinal = (byte) libraryOrdinal;

        boolean weakImport = (symbolFlags & BIND_SYMBOL_FLAGS_WEAK_IMPORT) != 0; // may be missing, and is NULL then
        MachOModule targetImage;
        if (libraryOrdinal == BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE) {
            targetImage = executableModule;
        } else if (libraryOrdinal == BIND_SPECIAL_DYLIB_SELF) {
            targetImage = module;
        } else if (libraryOrdinal == BIND_SPECIAL_DYLIB_FLAT_LOOKUP) {
            for(MachOModule mm : modules.values().toArray(new MachOModule[0])) {
                if (doBindAt(type, pointer, addend, module, mm, symbolName)) {
                    return;
                }
            }
            if (!weakImport) {
                module.addNotBoundSymbol(symbolName);
            }
            return;
        } else if (libraryOrdinal <= 0) {
            throw new IllegalStateException(String.format("bad mach-o binary, unknown special library ordinal (%d) too big for symbol %s in %s: symbolFlags=0x%x", libraryOrdinal, symbolName, module.getPath(), symbolFlags));
        } else if (libraryOrdinal <= module.ordinalList.size()) {
            String path = module.ordinalList.get(libraryOrdinal - 1);
            targetImage = this.modules.get(FilenameUtils.getName(path));
            if (targetImage == null) { // LOAD_WEAK_DYLIB
                if (log.isDebugEnabled()) {
                    log.debug("doBindAt LOAD_WEAK_DYLIB: {}", path);
                }
                if (!weakImport) {
                    module.addNotBoundSymbol(symbolName);
                }
                return;
            }
        } else {
            throw new IllegalStateException(String.format("bad mach-o binary, library ordinal (%d) too big (max %d) for symbol %s in %s", libraryOrdinal, module.ordinalList.size(), symbolName, module.getPath()));
        }

        if (!doBindAt(type, pointer, addend, module, targetImage, symbolName) && !weakImport) {
            module.addNotBoundSymbol(symbolName);
        }
    }

    private UnidbgPointer tlvBootstrap;

    /**
     * What dyld makes the thunk of the thread local variables: it gives their address in the current thread.
     */
    final UnidbgPointer getTlvBootstrap() {
        if (tlvBootstrap == null) {
            tlvBootstrap = emulator.getSvcMemory().registerSvc(new Arm64Svc("tlv_bootstrap") {
                @Override
                public long handle(Emulator<?> emulator) {
                    UnidbgPointer descriptor = emulator.getContext().getPointerArg(0);
                    MachOModule module = (MachOModule) emulator.getMemory().findModuleByAddress(descriptor.peer);
                    return module.getThreadLocal(descriptor);
                }
            });
        }
        return tlvBootstrap;
    }

    final Symbol findSymbolInternal(MachOModule targetImage, String symbolName) {
        if (emulator.is64Bit() && "libSystem.B.dylib".equals(targetImage.name) && "__tlv_bootstrap".equals(symbolName)) { // iOS 7.1 lacks it
            return new VirtualSymbol(symbolName, targetImage, getTlvBootstrap().peer);
        }
        if ("CoreFoundation".equals(targetImage.name)) {
            if ("___kCFBooleanFalse".equals(symbolName) ||
                    "___kCFBooleanTrue".equals(symbolName)) {
                Symbol symbol = targetImage.findSymbolByName(symbolName.substring(2), false);
                if (symbol == null) {
                    throw new IllegalStateException();
                }
                long address = symbol.getAddress();
                Pointer pointer = UnidbgPointer.pointer(emulator, address);
                assert pointer != null;
                long value = pointer.getLong(0);
                return new ExportSymbol(symbolName, value, targetImage, 0, com.github.unidbg.ios.MachO.EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE);
            }
        }
        Symbol symbol = targetImage.findSymbolByName(symbolName, false);
        if (symbol != null) {
            return symbol;
        }
        if ("CFNetwork".equals(targetImage.name)) {
            MachOModule foundation = modules.get("Foundation");
            if (foundation != null) {
                symbol = findSymbolInternal(foundation, symbolName);
                if (symbol != null) {
                    if (log.isDebugEnabled()) {
                        log.debug("Redirect symbol={}", symbol);
                    }
                }
            }
        }
        return symbol;
    }

    private boolean doBindAt(int type, Pointer pointer, long addend, MachOModule module, MachOModule targetImage, String symbolName) {
        Symbol symbol = this.findSymbolInternal(targetImage, symbolName);
        if (symbol == null) {
            if (log.isDebugEnabled()) {
                log.info("doBindAt type={}, symbolName={}, targetImage={}", type, symbolName, targetImage);
            }
            long bindAt = 0;
            for (HookListener listener : hookListeners) {
                long hook = listener.hook(emulator.getSvcMemory(), module.name, symbolName, HookListener.EACH_BIND);
                if (hook > 0) {
                    bindAt = hook;
                    break;
                }
            }
            if (bindAt > 0) {
                Pointer newPointer = UnidbgPointer.pointer(emulator, bindAt + addend);
                switch (type) {
                    case BIND_TYPE_POINTER:
                        pointer.setPointer(0, newPointer);
                        break;
                    case BIND_TYPE_TEXT_ABSOLUTE32:
                    case BIND_TYPE_TEXT_PCREL32:
                    default:
                        throw new IllegalStateException("bad bind type " + type);
                }
                return true;
            }
            return false;
        }

        long bindAt = symbol.getAddress();
        for (HookListener listener : hookListeners) {
            long hook = listener.hook(emulator.getSvcMemory(), symbol.getModuleName(), symbol.getName(), bindAt);
            if (hook > 0) {
                bindAt = hook;
                break;
            }
        }
        bindAt += addend;

        if (log.isTraceEnabled()) {
            log.trace("doBindAt 0x={}, type={}, symbolName={}, addend={}, lazy=" + false + ", symbol={}, pointer={}, bindAt=0x{}", Long.toHexString(symbol.getValue()), type, symbol.getModuleName(), addend, symbol, pointer, Long.toHexString(bindAt));
        }

        Pointer newPointer = UnidbgPointer.pointer(emulator, bindAt);
        switch (type) {
            case BIND_TYPE_POINTER:
                pointer.setPointer(0, newPointer);
                break;
            case BIND_TYPE_TEXT_ABSOLUTE32:
                pointer.setInt(0, (int) (symbol.getAddress() + addend));
                break;
            case BIND_TYPE_TEXT_PCREL32:
            default:
                throw new IllegalStateException("bad bind type " + type);
        }
        return true;
    }

    private String maxDylibName;
    private long maxSizeOfDylib;

    private void write_mem(int offset, int size, long begin, ByteBuffer buffer) {
        if (size > 0) {
            buffer.limit(offset + size);
            buffer.position(offset);
            byte[] data = new byte[size];
            buffer.get(data);
            pointer(begin).write(data);
        } else if(size < 0) {
            log.warn("write_mem offset={}, size={}, begin=0x{}", offset, offset, Long.toHexString(begin));
        }
    }

    final Map<String, MachOModule> modules = new LinkedHashMap<>();
    final Map<String, MachOModule> path_modules = new HashMap<>();
    /** The install paths of the libraries that are mapped, but wait for others to be loaded before they are modules. */
    final Set<String> loadingPaths = new HashSet<>();

    static int getProtection(MachO.VmProt vmProt) {
        int prot = UnicornConst.UC_PROT_NONE;
        if (vmProt.read()) prot |= UnicornConst.UC_PROT_READ;
        if (vmProt.write()) prot |= UnicornConst.UC_PROT_WRITE;
        if (vmProt.execute()) prot |= UnicornConst.UC_PROT_EXEC;
        return prot;
    }

    @Override
    public int brk(long address) {
        throw new UnsupportedOperationException();
    }

    @Override
    public Runnable saveMemory() {
        Map<String, MachOModule> modules = new LinkedHashMap<>(this.modules), path_modules = new HashMap<>(this.path_modules);
        List<UnidbgPointer> addImageCallbacks = new ArrayList<>(this.addImageCallbacks);
        List<UnidbgPointer> loadImageCallbacks = new ArrayList<>(this.loadImageCallbacks);
        List<UnidbgPointer> bulkImageCallbacks = new ArrayList<>(this.bulkImageCallbacks);
        ObjcCallbacks objcCallbacks = this.objcCallbacks;
        List<Runnable> states = new ArrayList<>(Arrays.asList(super.saveMemory(), imageStates.save(), allImageInfos.save(), ((Dyld) emulator.getDlfcn()).save()));
        modules.values().forEach(module -> states.add(module.saveReferenceCount()));
        return () -> {
            states.forEach(Runnable::run);
            this.modules.clear();
            this.modules.putAll(modules);
            this.path_modules.clear();
            this.path_modules.putAll(path_modules);
            replace(this.addImageCallbacks, addImageCallbacks);
            replace(this.loadImageCallbacks, loadImageCallbacks);
            replace(this.bulkImageCallbacks, bulkImageCallbacks);
            this.objcCallbacks = objcCallbacks;
        };
    }

    private static void replace(List<UnidbgPointer> list, List<UnidbgPointer> content) {
        list.clear();
        list.addAll(content);
    }

    private Symbol malloc, free;

    @Override
    public MemoryBlock malloc(int length, boolean runtime) {
        if (runtime) {
            return MemoryBlockImpl.alloc(this, length);
        } else {
            return MemoryAllocBlock.malloc(emulator, malloc, free, length);
        }
    }

    private int lastErrno;
    private int syscallErrno;

    @Override
    public int getLastErrno() {
        return lastErrno;
    }

    /**
     * @return the errno that was set since the last time this was asked, EPERM without one
     */
    final int takeSyscallErrno() {
        int errno = syscallErrno;
        syscallErrno = 0;
        return errno == 0 ? UnixEmulator.EPERM : errno;
    }

    @Override
    public void setErrno(int errno) {
        this.lastErrno = errno;
        this.syscallErrno = errno;
        Task task = emulator.get(Task.TASK_KEY);
        if (task != null && task.setErrno(emulator, errno)) {
            return;
        }
        if (this.errno != null) {
            this.errno.setInt(0, errno);
        }
    }

    @Override
    public Module dlopen(String path) {
        return dlopen(path, true);
    }

    private void processBind(MachOModule m) {
        m.bindLate();
        bindIndirectSymbolPointers(m);
        setupLazyPointerHandler(m);
    }

    public boolean dlopen_preflight(String path) {
        MachOModule loaded = modules.get(FilenameUtils.getName(path));
        if (loaded != null) {
            return true;
        }
        LibraryFile libraryFile = findSystemLibrary(path);
        return libraryFile != null;
    }

    private static String followLink(String path) {
        return "/usr/lib/libSystem.dylib".equals(path) ? LIB_SYSTEM : path;
    }

    /**
     * @return null when the library is not loaded
     */
    final Module findLoaded(String path) {
        MachOModule loadedModule = modules.get(FilenameUtils.getName(followLink(path)));
        if (loadedModule != null) {
            return loadedModule;
        }
        for (Module module : getLoadedModules()) {
            for (MemRegion memRegion : module.getRegions()) {
                if (path.equals(memRegion.getName())) {
                    return module;
                }
            }
        }
        return null;
    }

    @Override
    public Module dlopen(String path, boolean callInit) {
        Module loadedModule = findLoaded(path);
        if (loadedModule != null) {
            loadedModule.addReferenceCount();
            return loadedModule;
        }

        LibraryFile libraryFile = findSystemLibrary(followLink(path));
        if (libraryFile == null) {
            return null;
        }

        MachOModule module = loadInternalPhase(libraryFile, true, false, Collections.emptyList());

        try {
            loadLazyLibraries();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        for (MachOModule m : modules.values()) {
            processBind(m);
        }
        if (callInit) {
            notifyBound();
        }

        if (!callInitFunction) { // No need call init array
            for (MachOModule m : modules.values()) {
                m.initFunctionList.clear();
            }
        }

        if (callInit) {
            for (MachOModule m : modules.values().toArray(new MachOModule[0])) {
                if (m.symbolNotBound.isEmpty()) {
                    initialize(m);
                }
                notifyInitialized(m);
            }
            module.checkInitialized();
        }

        module.addReferenceCount();
        return module;
    }

    @Override
    public boolean dlclose(long handle) {
        throw new UnsupportedOperationException();
    }


    @Override
    public Symbol dlsym(long handle, String symbolName) {
        for (MachOModule module : modules.values()) {
            if (module.machHeader == handle) {
                return module.findSymbolByName(symbolName, false);
            }
            if (handle == Dyld.RTLD_NEXT) {
                Symbol symbol = module.findSymbolByName(symbolName, false);
                if (symbol != null) {
                    return symbol;
                }
            }
        }
        if (handle == Dyld.RTLD_DEFAULT) {
            for (Module module : modules.values()) {
                Symbol symbol = module.findSymbolByName(symbolName, false);
                if (symbol != null) {
                    return symbol;
                }
            }
        }
        log.info("dlsym failed: handle={}, symbolName={}", handle, symbolName);
        return null;
    }

    @Override
    public Collection<Module> getLoadedModules() {
        return new ArrayList<>(modules.values());
    }

    /**
     * @return the images that dyld tells of, the program first
     */
    final List<Module> getLoadedModulesNoVirtual() {
        List<Module> list = new ArrayList<>(modules.size());
        for (MachOModule mm : modules.values()) {
            if (mm == executableModule) {
                list.add(0, mm);
            } else if (!mm.isVirtual()) {
                list.add(mm);
            }
        }
        return list;
    }

    @Override
    public String getMaxLengthLibraryName() {
        return maxDylibName;
    }

    @Override
    public long getMaxSizeOfLibrary() {
        return maxSizeOfDylib;
    }

    final List<UnidbgPointer> addImageCallbacks = new ArrayList<>();
    /** Those of _dyld_register_for_image_loads. */
    final List<UnidbgPointer> loadImageCallbacks = new ArrayList<>();
    /** Those of _dyld_register_for_bulk_image_loads. */
    final List<UnidbgPointer> bulkImageCallbacks = new ArrayList<>();
    final ImageStateHandlers imageStates;
    ObjcCallbacks objcCallbacks; // null until libobjc is initialized

    private void setExecuteModule(MachOModule module) {
        if (executableModule == null) {
            executableModule = module;

            vars.setPointer(0, UnidbgPointer.pointer(emulator, module.machHeader)); // _NSGetMachExecuteHeader
            if (isHostSystem()) {
                DarwinSyscallHandler handler = (DarwinSyscallHandler) syscallHandler;
                handler.setSandboxed(handler.parseEntitlements(emulator).containsKey(DarwinSyscallHandler.APP_SANDBOX));
            }
        }
    }

    MachOModule executableModule;

    /**
     * @return zeros while no program is loaded
     */
    final byte[] getProgramUUID() {
        return executableModule == null ? new byte[16] : executableModule.getUUID();
    }

    final long allocate(long size, long mask) {
        if (log.isDebugEnabled()) {
            log.debug("allocate size=0x{}, mask=0x{}", Long.toHexString(size), Long.toHexString(mask));
        }

        long address = allocateMapAddress(mask, size);
        mapMemory(address, size, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        return address;
    }

    /**
     * Allocates memory at the address, whole pages.
     *
     * @param overwrite whether it takes the place of what is mapped there
     * @return false if something is mapped there, be it only in part of the range, or if a process has no such addresses
     */
    final boolean allocateAt(long address, long size, int prot, boolean overwrite) {
        if (!hasAddresses(address, size)) {
            return false;
        }
        if (isMapped(address, size)) {
            if (!overwrite) {
                return false;
            }
            munmap(address, size);
        }
        if (prot == UnicornConst.UC_PROT_NONE) {
            addMapping(MemoryMap.reserve(address, size));
        } else {
            mapMemory(address, size, prot);
        }
        if (address + size >= mmapBaseAddress) {
            setMMapBaseAddress(address + size);
        }
        return true;
    }

    final void mapMemory(long address, long size, int prot) {
        backend.mem_map(address, size, prot);
        addMapping(new MemoryMap(address, size, prot));
    }

    /**
     * Maps memory with the content of a file, that never gets what is written there.
     */
    final void mapFile(long address, long size, int prot, File file, long offset, FileChanges changes) {
        backend.mem_map_file(address, size, prot, file, offset, changes);
        addMapping(new MemoryMap(address, size, prot));
    }

    private void addMapping(MemoryMap map) {
        if (mMapListener != null) {
            mMapListener.onMap(map.base, map.size, map.prot);
        }
        if (memoryMap.put(map.base, map) != null) {
            log.warn("Replace memory map address=0x{}", Long.toHexString(map.base));
        }
    }

    /**
     * @return whether the libraries are those of a system, and not the ones that unidbg has
     */
    public boolean isUsingFirmware() {
        return false;
    }

    public Module getExecutableModule() {
        return executableModule;
    }

    private final List<HostPages> pagesOfSeveralAddresses = new ArrayList<>();

    /**
     * Has the memory of the process at another address too: what is written at one of them is there at the other as well.
     *
     * @param size of whole pages
     * @return the other address, 0 when a part of the memory is not there or there are no addresses left
     */
    final long mapAgain(long source, long size) {
        List<MemoryMap> parts = new ArrayList<>();
        long found = 0;
        for (MemoryMap map : getMemoryMap()) {
            long from = Math.max(source, map.base), to = Math.min(source + size, map.base + map.size);
            if (from < to && !map.reserved) {
                parts.add(map.part(from, to - from, map.prot));
                found += to - from;
            }
        }
        long target = allocateMapAddress(0, size);
        if (found != size || !hasAddresses(target, size)) {
            return 0;
        }
        for (MemoryMap part : parts) {
            MemoryMap shared = share(part);
            mapPages(MemoryMap.ofFile(target + (part.base - source), part.size, part.prot, shared.file, shared.offset, false));
        }
        return target;
    }

    /**
     * @return what is allowed in all of the memory
     */
    final int getCommonProtection(long address, long size) {
        return getMemoryMap().stream().filter(map -> map.base < address + size && address < map.base + map.size).mapToInt(map -> map.prot).reduce(UnicornConst.UC_PROT_ALL, (a, b) -> a & b);
    }

    /**
     * Moves the memory to pages that can be at several addresses, unless it is in such already.
     */
    private MemoryMap share(MemoryMap part) {
        if (part.file != null && ((SharedMapping) part.file).getPages() != null) {
            return part;
        }
        HostPages pages = HostPages.allocate((part.size + HostPages.ALIGNMENT - 1) & -HostPages.ALIGNMENT);
        pagesOfSeveralAddresses.add(pages);
        pages.getMemory().write(0, backend.mem_read(part.base, part.size), 0, (int) part.size);
        munmap(part.base, part.size);
        MemoryMap shared = MemoryMap.ofFile(part.base, part.size, part.prot, SharedMapping.ofMemory(pages), 0, false);
        mapPages(shared);
        return shared;
    }

    private void mapPages(MemoryMap map) {
        backend.mem_map_ptr(map.base, map.size, map.prot, ((SharedMapping) map.file).getPages().getMemory().share(map.offset));
        addMapping(map);
    }

    /**
     * Call before the emulator closes: the memory of {@link #mapAgain} is not that of the backend.
     */
    final void close() {
        getMemoryMap().stream().filter(map -> map.file != null && ((SharedMapping) map.file).getPages() != null).forEach(map -> backend.mem_unmap(map.base, map.size));
        pagesOfSeveralAddresses.forEach(HostPages::close);
    }

    /**
     * Maps what is at another address once more, with its protection. It is not the same memory: what is written at one address later is
     * not seen at the other.
     *
     * @return the protection
     */
    final int remap(long target, long source, long size) {
        byte[] content = backend.mem_read(source, size);
        int prot = getMemoryMap().stream().filter(map -> source >= map.base && source < map.base + map.size).findFirst().orElseThrow(IllegalStateException::new).prot;
        if (isMapped(target, size)) {
            munmap(target, size);
        }
        mapMemory(target, size, prot);
        backend.mem_write(target, content);
        return prot;
    }

    @Override
    public long mmap2(long start, long length, int prot, int flags, int fd, long offset) {
        long aligned = ARM.alignSize(length, emulator.getPageSize());
        boolean shared = (flags & com.github.unidbg.ios.MachO.MAP_SHARED) != 0;
        boolean isAnonymous = (flags & com.github.unidbg.ios.MachO.MAP_ANONYMOUS) != 0 || flags == 0 && fd <= 0; // the latter for Java code
        FileIO file = isAnonymous ? null : syscallHandler.getFileIO(fd);
        if (!isAnonymous && file == null) {
            return -UnixEmulator.EBADF;
        }
        int error = checkMapping(file, prot, shared);
        if (error != 0) {
            return error;
        }

        final long addr;
        if ((flags & MAP_FIXED) != 0) {
            if (start % emulator.getPageSize() != 0) {
                return -UnixEmulator.EINVAL;
            }
            if (isMapped(start, aligned)) {
                munmap(start, aligned);
            }
            addr = start;
        } else {
            addr = allocateMapAddress(0, aligned);
            if (!hasAddresses(addr, aligned)) {
                return -UnixEmulator.ENOMEM;
            }
        }

        if (file == null) {
            backend.mem_map(addr, aligned, prot);
        } else {
            error = mapFile(file, addr, aligned, prot, offset, length, shared);
            if (error != 0) {
                return error;
            }
        }
        if (file != null || shared) {
            addMapping(MemoryMap.ofFile(addr, aligned, prot, file == null ? SharedMapping.ofMemory() : SharedMapping.ofFile(emulator, (DarwinFileIO) file, checkMapping(file, UnicornConst.UC_PROT_WRITE, shared) == 0), offset, shared));
        } else {
            addMapping(new MemoryMap(addr, aligned, prot));
        }
        if (log.isDebugEnabled()) {
            log.debug("mmap2 addr=0x{}, mmapBaseAddress=0x{}, start=0x{}, length=0x{}, prot={}, flags=0x{}, fd={}, offset=0x{}", Long.toHexString(addr), Long.toHexString(mmapBaseAddress), Long.toHexString(start), Long.toHexString(length), prot, Integer.toHexString(flags), fd, Long.toHexString(offset));
        }
        return addr;
    }

    @Override
    public Module loadVirtualModule(String name, Map<String, UnidbgPointer> symbols) {
        MachOModule module = MachOModule.createVirtualModule(name, symbols, emulator);
        modules.put(name, module);
        if (maxDylibName == null || name.length() > maxDylibName.length()) {
            maxDylibName = name;
        }
        return module;
    }
}
