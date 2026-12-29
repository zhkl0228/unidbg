package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.LibraryFile;
import com.sun.jna.Pointer;
import io.kaitai.MachO;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;
import unicorn.Arm64Const;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

/**
 * What libdyld asks dyld for since iOS 15, which is nearly everything: both meet in the section __dyld4 of libdyld, since iOS 18 in
 * __dyld_apis, where dyld leaves an object of its class dyld4::APIs, and libdyld calls the virtual functions of that. Many of them
 * are those that _dyld_func_lookup had before, others were in libdyld itself.
 */
final class SharedCacheDyld4 extends SharedCacheDyld {

    private final SharedCacheLoader loader;

    SharedCacheDyld4(SharedCacheLoader loader, SvcMemory svcMemory) {
        super(loader, svcMemory);
        this.loader = loader;

        add("__dyld_NSVersionOfLinkTimeLibrary", context -> { // int32_t (const char* libraryName)
            List<MachO.DylibCommand> libraries = getLibraries((MachOModule) loader.getExecutableModule(), MachO.LoadCommandType.LOAD_DYLIB, MachO.LoadCommandType.LOAD_WEAK_DYLIB);
            return findVersion(libraries, context);
        });
        add("__dyld_NSVersionOfRunTimeLibrary", context -> { // int32_t (const char* libraryName)
            List<MachO.DylibCommand> libraries = new ArrayList<>();
            loader.getLoadedModulesNoVirtual().forEach(module -> libraries.addAll(getLibraries((MachOModule) module, MachO.LoadCommandType.ID_DYLIB)));
            return findVersion(libraries, context);
        });
        addVersions();
        add("__dyld_get_image_uuid", context -> { // bool (const mach_header* mh, uuid_t uuid)
            context.getPointerArg(1).write(0, getModule(context).getUUID(), 0, 16);
            return 1;
        });
        add("__dyld_get_dlopen_image_header", context -> getModule(context).machHeader); // const mach_header* (void* handle), and the header is the handle here
        add("__dyld_shared_cache_contains_path", context -> getRealPath(context) == null ? 0 : 1);
        add("__dyld_shared_cache_real_path", context -> { // const char* (const char* path)
            String path = getRealPath(context);
            return path == null ? 0 : UnidbgPointer.nativeValue(realPaths.computeIfAbsent(path, svcMemory::writeStackString));
        });
        add("__dyld_shared_cache_optimized", context -> 1);
        add("__dyld_shared_cache_is_locally_built", context -> 0);
        add("__dyld_launch_mode", context -> DYLD_LAUNCH_MODE_OPTIMIZED_DYLD_CACHE);
        add("__dyld_need_closure", context -> 0);
        add("__dyld_has_fix_for_radar", context -> 0);
        add("__dyld_swift_optimizations_version", context -> 0); // Swift looks at the libraries itself then
        add("__dyld_has_preoptimized_swift_protocol_conformances", context -> 0);
        for (String name : new String[]{"atfork_prepare", "atfork_parent", "before_fork_dlopen", "after_fork_dlopen_parent", "after_fork_dlopen_child"}) {
            add("__dyld_" + name, context -> 0);
        }
        // these since iOS 18
        add("__dyld_all_image_infos_TEMP", context -> loader.updateAllImageInfos().peer);
        add("__dyld_get_swift_prespecialized_data", context -> 0); // as for a version of the cache's optimizations that Swift does not know
        add("__dyld_dlsym_blocked", context -> 0);
        add("__dyld_stack_range", context -> { // void (const void** bottom, const void** top)
            context.getPointerArg(0).setLong(0, 0); // dyld has a stack of its own only on arm64e
            context.getPointerArg(1).setLong(0, 0);
            return 0;
        });
        UnidbgPointer protect = svcMemory.registerSvc(new Arm64Svc("protect_tpro_memory") {
            @Override
            public long handle(Emulator<?> emulator) {
                if (--protectedWriters == 0) {
                    loader.setWritable(DyldSharedCache.Mapping::isProtectedData, false);
                }
                return 0;
            }
        });
        addCalling("__dyld_call_with_writable_tpro_memory", (emulator, context) -> { // since iOS 26: void (void (*function)(void* context), void* context)
            if (protectedWriters++ == 0) {
                loader.setWritable(DyldSharedCache.Mapping::isProtectedData, true);
            }
            CallingSvc.pushCalls(emulator, Arrays.asList(new long[]{context.getLongArg(0), context.getLongArg(1)}, new long[]{protect.peer}), 0);
        });
        addCalling("__dyld_lazy_load", (emulator, context) -> { // since iOS 27: void (uint32_t* loaded, const mach_header* mh)
            UnidbgPointer loaded = context.getPointerArg(0);
            dlopen(emulator, loader.bindLazyLibrary(getModule(context, 1), loaded), RTLD_FIRST);
            loaded.setInt(0, 1);
        });
        addForObjc();
        addThreadLocals();
    }

    private int protectedWriters; // calls of _dyld_call_with_writable_tpro_memory that have not returned

    private static final int DYLD_LAUNCH_MODE_OPTIMIZED_DYLD_CACHE = 0x40;

    private final Map<String, Pointer> realPaths = new HashMap<>();

    /**
     * @param context has the path of a library
     * @return the one that the shared cache has it by, null when it does not have it
     */
    private String getRealPath(RegisterContext context) {
        LibraryFile library = loader.findSystemLibrary(context.getPointerArg(0).getString(0));
        return library instanceof SharedCacheImage ? library.getPath() : null;
    }

    private static List<String> readLines(String resource) {
        return IOUtils.readLines(Objects.requireNonNull(SharedCacheDyld4.class.getResourceAsStream(resource)), StandardCharsets.UTF_8).stream()
                .filter(line -> !line.startsWith("#")).collect(Collectors.toList());
    }

    /**
     * @param section struct LibdyldDyld4Section, whose first members are for dyld to set, and since iOS 18 only the first
     */
    void connect(UnidbgPointer section) {
        section.setPointer(0, createFunctions());
        if (loader.getLibraryVersion() < 18) {
            section.setPointer(8, loader.updateAllImageInfos());
        }
    }

    private UnidbgPointer createFunctions() {
        List<String> names = new ArrayList<>();
        for (String line : readLines("/ios/dyld_functions.txt")) {
            String[] fields = line.split(" "); // the second one is the last version with the function
            if (fields.length == 1 || loader.getLibraryVersion() <= Integer.parseInt(fields[1])) {
                names.add(fields[0]);
            }
        }
        UnidbgPointer object = svcMemory.allocate((names.size() + 1) * 8, "dyld4::APIs");
        object.setPointer(0, object.share(8));
        for (int i = 0; i < names.size(); i++) {
            object.setPointer((i + 1) * 8L, createMethod(names.get(i)));
        }
        return object;
    }

    /**
     * @return the function without its first argument, which is the object
     */
    private UnidbgPointer createMethod(String name) {
        int prefix = name.startsWith("_dyld_") ? 6 : name.startsWith("dyld_") ? 5 : 0;
        Pointer function = findFunction("__dyld_" + name.substring(prefix));
        if (function == null) {
            return svcMemory.registerSvc(new Arm64Svc(name) {
                @Override
                public long handle(Emulator<?> emulator) {
                    throw new UnsupportedOperationException(name + " of dyld is called from " + emulator.getContext().getLRPointer());
                }
            });
        }
        try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
            byte[] code = keystone.assemble(Arrays.asList(
                    "mov x0, x1",
                    "mov x1, x2",
                    "mov x2, x3",
                    "mov x3, x4",
                    "ldr x16, #0x18", // what is behind the code
                    "br x16")).getMachineCode();
            UnidbgPointer pointer = svcMemory.allocate(code.length + 8, name);
            pointer.write(code);
            pointer.setPointer(code.length, function);
            return pointer;
        }
    }

    // --- the functions that an image binds when it calls them first

    private long stubBinder;

    /**
     * dyld 4 binds all of them at once, and libdyld ends the process where an older image comes to dyld_stub_binder.
     */
    @Override
    public long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
        if (!"dyld_stub_binder".equals(symbolName)) {
            return super.hook(svcMemory, libraryName, symbolName, old);
        }
        if (stubBinder == 0) {
            stubBinder = svcMemory.registerSvc(new StubBinder()).peer;
        }
        return stubBinder;
    }

    /**
     * Goes on with the function that the image wants to call. The image has pushed an address of its own and where the function is
     * in the information for binding.
     */
    private static final class StubBinder extends Arm64Svc {

        StubBinder() {
            super("dyld_stub_binder");
        }

        @Override
        public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
            try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                byte[] code = keystone.assemble(Arrays.asList("svc #0x" + Integer.toHexString(svcNumber), "br x16")).getMachineCode();
                UnidbgPointer pointer = svcMemory.allocate(code.length, getName());
                pointer.write(code);
                return pointer;
            }
        }

        @Override
        public long handle(Emulator<?> emulator) {
            EditableArm64RegisterContext context = emulator.getContext();
            UnidbgPointer stack = context.getStackPointer();
            MachOModule image = (MachOModule) emulator.getMemory().findModuleByAddress(stack.getLong(8));
            context.setXLong(16, image.doBindFastLazySymbol(emulator, (int) stack.getLong(0)));
            context.setStackPointer(stack.share(16));
            return context.getXLong(0);
        }
    }

    // --- the versions of images

    private static List<MachO.DylibCommand> getLibraries(MachOModule module, MachO.LoadCommandType... types) {
        return module.machO.loadCommands().stream().filter(command -> Arrays.asList(types).contains(command.type()))
                .map(command -> (MachO.DylibCommand) command.body()).collect(Collectors.toList());
    }

    /**
     * @param context has the name of a framework, or that of a library without its lib and what follows a dot
     */
    private static long findVersion(List<MachO.DylibCommand> libraries, RegisterContext context) {
        String name = context.getPointerArg(0).getString(0);
        for (MachO.DylibCommand library : libraries) {
            String file = FilenameUtils.getName(library.name());
            if (file.equals(name) || file.startsWith("lib" + name + ".") && file.endsWith(".dylib")) {
                return library.currentVersion();
            }
        }
        return -1;
    }

    private void addVersions() {
        add("__dyld_get_active_platform", context -> loader.getPlatform());
        add("__dyld_get_base_platform", context -> getBasePlatform(context.getIntArg(0)));
        add("__dyld_is_simulator_platform", context -> context.getIntArg(0) == PLATFORM_IOS_SIMULATOR ? 1 : 0);
        add("__dyld_get_sdk_version", context -> getSdkVersion(getModule(context)));
        add("__dyld_get_min_os_version", context -> getMinimumVersion(getModule(context)));
        add("__dyld_get_program_sdk_version", context -> getSdkVersion(getProgram()));
        add("__dyld_get_program_min_os_version", context -> getMinimumVersion(getProgram()));
        add("__dyld_sdk_at_least", context -> isAtLeast(getSdkVersion(getModule(context)), context.getLongArg(1)));
        add("__dyld_minos_at_least", context -> isAtLeast(getMinimumVersion(getModule(context)), context.getLongArg(1)));
        add("__dyld_program_sdk_at_least", context -> isAtLeast(getSdkVersion(getProgram()), context.getLongArg(0)));
        add("__dyld_program_minos_at_least", context -> isAtLeast(getMinimumVersion(getProgram()), context.getLongArg(0)));
        add("__dyld_get_program_sdk_version_token", context -> createBuildVersion(getSdkVersion(getProgram())));
        add("__dyld_get_program_minos_version_token", context -> createBuildVersion(getMinimumVersion(getProgram())));
        add("__dyld_version_token_get_platform", context -> context.getIntArg(0));
        add("__dyld_version_token_at_least", context -> isAtLeast((int) (context.getLongArg(0) >>> 32), context.getLongArg(1)));
        addCalling("__dyld_get_image_versions", (emulator, context) -> { // void (const mach_header* mh, void (^)(dyld_platform_t, uint32_t sdk, uint32_t minimum))
            MachOModule module = getModule(context);
            CallingSvc.pushCalls(emulator, Collections.singletonList(createBlockCall(context.getPointerArg(1), loader.getPlatform(), getSdkVersion(module), getMinimumVersion(module))), 0);
        });
    }

    /**
     * @return dyld_build_version_t: a platform and a version
     */
    private long createBuildVersion(int version) {
        return (long) version << 32 | loader.getPlatform();
    }

    private void addCalling(String name, BiConsumer<Emulator<?>, RegisterContext> function) {
        add(name, svcMemory.registerSvc(new CallingSvc(name) {
            @Override
            public long handle(Emulator<?> emulator) {
                function.accept(emulator, emulator.getContext());
                return 0;
            }
        }));
    }

    private static final int PLATFORM_IOS_SIMULATOR = 7;

    private static int getBasePlatform(int platform) {
        return platform == PLATFORM_IOS_SIMULATOR ? PLATFORM_IOS : platform;
    }

    private MachOModule getProgram() {
        return (MachOModule) loader.getExecutableModule();
    }

    /**
     * @param context has the header of an image as the first argument
     */
    private MachOModule getModule(RegisterContext context) {
        return getModule(context, 0);
    }

    private MachOModule getModule(RegisterContext context, int index) {
        return (MachOModule) loader.findModuleByAddress(context.getLongArg(index));
    }

    private int getSdkVersion(MachOModule module) {
        return module.getLibraryFile() instanceof SharedCacheImage ? loader.getCacheVersion() : MachOLoader.getSdkVersion(module.machO);
    }

    private int getMinimumVersion(MachOModule module) {
        return module.getLibraryFile() instanceof SharedCacheImage ? loader.getCacheVersion() : MachOLoader.getMinimumVersion(module.machO);
    }

    /** In the place of a platform when the version is the name of a set of versions, one for each platform. */
    private static final int VERSION_SET = -1;
    private static final TreeMap<Integer, Integer> VERSION_SETS = readVersionSets("/ios/version_sets.txt");
    private static final TreeMap<Integer, Integer> MACOS_VERSION_SETS = readVersionSets("/ios/version_sets_macos.txt");

    private static TreeMap<Integer, Integer> readVersionSets(String resource) {
        TreeMap<Integer, Integer> sets = new TreeMap<>();
        for (String line : readLines(resource)) {
            String[] fields = line.split(" ");
            sets.put(Integer.parseInt(fields[0], 16), new SystemVersion(fields[1]).packed());
        }
        return sets;
    }

    /**
     * @param least dyld_build_version_t
     */
    private long isAtLeast(int version, long least) {
        int platform = (int) least, leastVersion = (int) (least >>> 32);
        if (platform == VERSION_SET) {
            Map.Entry<Integer, Integer> set = (loader.getPlatform() == PLATFORM_MACOS ? MACOS_VERSION_SETS : VERSION_SETS).ceilingEntry(leastVersion);
            return set != null && version >= set.getValue() ? 1 : 0;
        }
        return getBasePlatform(platform) == loader.getPlatform() && version >= leastVersion ? 1 : 0;
    }

    // --- for the Objective-C runtime

    private void addForObjc() {
        // void (const struct _dyld_objc_callbacks* callbacks)
        add("__dyld_objc_register_callbacks", svcMemory.registerSvc(new ObjcRegisterSvc("dyld_objc_register_callbacks") {
            @Override
            ObjcCallbacks createCallbacks(RegisterContext context) {
                return readCallbacks(context.getPointerArg(0));
            }
        }));
        add("__dyld_for_objc_header_opt_ro", context -> loader.getObjcOptimizations().images);
        add("__dyld_for_objc_header_opt_rw", context -> loader.getObjcOptimizations().imageStates);
        add("__dyld_is_preoptimized_objc_image_loaded", context -> loader.getObjcOptimizations().isLoaded(context.getIntArg(0)) ? 1 : 0);
        add("__dyld_lookup_section_info", context -> { // struct {void* buffer; size_t size;} (const struct mach_header* mh, _dyld_section_location_info_t info, int kind)
            long[] section = getSections(context).getOrDefault(SECTIONS[context.getIntArg(2)], NO_SECTION);
            ((EditableArm64RegisterContext) context).setXLong(1, section[1]);
            return section[0];
        });
        add("__dyld_get_lib_msg_send_offsets", context -> { // struct {const uint64_t* offsets; size_t count;} (void)
            long[] libraries = loader.cache.getMessageSendLibraries();
            ((EditableArm64RegisterContext) context).setXLong(1, libraries[1]);
            return libraries[0];
        });
        add("__dyld_objc_uses_large_shared_cache", context -> 1);
        add("__dyld_is_objc_constant", context -> 0);
        add("__dyld_objc_class_count", context -> loader.getObjcOptimizations().getClassCount());
        add("__dyld_get_objc_selector", context -> loader.getObjcOptimizations().findSelector(context.getPointerArg(0).getString(0)));
        // void (const char* name, void (^callback)(void* object, bool isLoaded, bool* stop))
        addCalling("__dyld_for_each_objc_class", (emulator, context) ->
                visit(emulator, loader.getObjcOptimizations().findClasses(context.getPointerArg(0).getString(0)), context.getPointerArg(1)));
        addCalling("__dyld_for_each_objc_protocol", (emulator, context) ->
                visit(emulator, loader.getObjcOptimizations().findProtocols(context.getPointerArg(0).getString(0)), context.getPointerArg(1)));
    }

    /**
     * @param callbacks begins with its version. Behind the two functions that are used there is one for images that are unmapped, and
     *                  one for classes that take the place of those of the cache
     */
    private ObjcCallbacks readCallbacks(UnidbgPointer callbacks) {
        long version = callbacks.getLong(0), mapped = callbacks.getLong(8), init = callbacks.getLong(16);
        if (version == 1) {
            return new ObjcCallbacks(mapped, init);
        }
        if (version == 3 || version == 4) { // since iOS 17, and since iOS 18 with signatures for arm64e
            return new ImageInfoCallbacks(mapped, init, svcMemory, loader);
        }
        throw new UnsupportedOperationException("The callbacks of libobjc are of version " + version);
    }

    /** In the order of enum _dyld_section_location_kind. */
    private static final String[] SECTIONS = {
            "__swift5_protos", "__swift5_proto", "__swift5_types", "__swift5_replace", "__swift5_replac2", "__swift5_acfuncs",
            "__objc_imageinfo", "__objc_selrefs", "__objc_msgrefs", "__objc_classrefs", "__objc_superrefs", "__objc_protorefs", "__objc_classlist",
            "__objc_nlclslist", "__objc_stublist", "__objc_catlist", "__objc_catlist2", "__objc_nlcatlist", "__objc_protolist", "__objc_fork_ok", "__objc_rawisa"
    };
    private static final long[] NO_SECTION = {0, 0};

    private final Map<Long, Map<String, long[]>> sections = new HashMap<>(); // by the header

    /**
     * @param context has the header of an image
     * @return the address and the size of each of its sections in __TEXT and the segments with data
     */
    private Map<String, long[]> getSections(RegisterContext context) {
        return sections.computeIfAbsent(context.getLongArg(0), header -> {
            MachOModule module = getModule(context);
            Map<String, long[]> result = new HashMap<>();
            for (MachO.LoadCommand command : module.machO.loadCommands()) {
                if (command.type() == MachO.LoadCommandType.SEGMENT_64) {
                    MachO.SegmentCommand64 segment = (MachO.SegmentCommand64) command.body();
                    segment.sections().forEach(section -> result.put(section.sectName(), new long[]{module.base + section.addr(), section.size()}));
                }
            }
            return result;
        });
    }

    private void visit(Emulator<?> emulator, List<Long> objects, UnidbgPointer block) {
        if (objects.isEmpty()) {
            CallingSvc.pushCalls(emulator, Collections.emptyList(), 0);
            return;
        }
        UnidbgPointer stop = CallingSvc.getFreeWord(emulator);
        Iterator<Long> iterator = objects.iterator();
        CallingSvc.pushCalls(emulator, Collections.singletonList(createNextCall(() -> iterator.hasNext() && stop.getByte(0) == 0 ? createBlockCall(block, iterator.next(), 1, stop.peer) : null)), 0);
    }

    private static long[] createBlockCall(UnidbgPointer block, long... arguments) {
        long[] call = new long[arguments.length + 2];
        call[0] = block.getLong(16);
        call[1] = block.peer;
        System.arraycopy(arguments, 0, call, 2, arguments.length);
        return call;
    }

    // --- the destructors of thread-local variables

    /** The functions of libdyld for dyld: an object of dyld4::LibSystemHelpers. */
    private UnidbgPointer helpers;
    private static final int PTHREAD_KEY_CREATE_THREAD_EXIT = 7, PTHREAD_SETSPECIFIC = 9;
    /** With which libpthread has _finalizeListTLV called at the end of a thread that has a value for it. */
    private UnidbgPointer key;
    /** Those of a thread with their arguments, by the address of its data, which a thread that calls fork has in the child too. */
    private final Map<Long, Deque<long[]>> destructors = new HashMap<>();

    private long[] createHelperCall(int function, long... arguments) {
        long[] call = new long[arguments.length + 2];
        call[0] = helpers.getPointer(0).getLong(function * 8L);
        call[1] = helpers.peer;
        System.arraycopy(arguments, 0, call, 2, arguments.length);
        return call;
    }

    private void addThreadLocals() {
        if (loader.getLibraryVersion() >= 18) {
            add("__dyld__libdyld_initialize", context -> 0); // libdyld has them itself
            return;
        }
        addCalling("__dyld__libdyld_initialize", (emulator, context) -> { // void (const LibSystemHelpers* helpers)
            helpers = context.getPointerArg(0);
            key = loader.malloc(8, true).getPointer();
            CallingSvc.pushCalls(emulator, Collections.singletonList(createHelperCall(PTHREAD_KEY_CREATE_THREAD_EXIT, key.peer)), 0);
        });
        addCalling("__dyld__tlv_atexit", (emulator, context) -> { // void (void (*function)(void* object), void* object)
            long thread = getThread(emulator);
            List<long[]> calls = destructors.containsKey(thread) ? Collections.emptyList() : Collections.singletonList(createHelperCall(PTHREAD_SETSPECIFIC, key.getLong(0), 1));
            destructors.computeIfAbsent(thread, key -> new ArrayDeque<>()).push(new long[]{context.getLongArg(0), context.getLongArg(1)});
            CallingSvc.pushCalls(emulator, calls, 0);
        });
        addCalling("__dyld__finalizeListTLV", (emulator, context) -> callDestructors(emulator)); // void (void* list)
        addCalling("__dyld__tlv_exit", (emulator, context) -> callDestructors(emulator));
    }

    private static long getThread(Emulator<?> emulator) {
        return emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0).longValue();
    }

    @Override
    Runnable save() {
        Map<Long, Deque<long[]>> destructors = new HashMap<>();
        this.destructors.forEach((thread, functions) -> destructors.put(thread, new ArrayDeque<>(functions)));
        Map<Long, Map<String, long[]>> sections = new HashMap<>(this.sections);
        return () -> {
            this.destructors.clear();
            this.destructors.putAll(destructors);
            this.sections.clear();
            this.sections.putAll(sections);
        };
    }

    /**
     * Calls the last one first, also one that such a call has added.
     */
    private void callDestructors(Emulator<?> emulator) {
        long thread = getThread(emulator);
        CallingSvc.pushCalls(emulator, Collections.singletonList(createNextCall(() -> {
            Deque<long[]> functions = destructors.get(thread);
            if (functions == null || functions.isEmpty()) {
                destructors.remove(thread);
                return null;
            }
            return functions.pop();
        })), 0);
    }

}
