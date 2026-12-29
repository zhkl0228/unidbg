package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.spi.LibraryFile;
import com.sun.jna.Pointer;
import org.apache.commons.io.FilenameUtils;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Queue;
import java.util.Set;

/**
 * Which library dlopen, dlsym and dlclose are about, as the linker of Android tells. Native code calls the functions of
 * {@link com.github.unidbg.linux.android.ArmLD} and of ArmLD64.
 */
public final class DynamicLinker {

    private static final int RTLD_NOLOAD = 4;
    private static final int RTLD_NODELETE = 0x1000;
    private static final int RTLD_GLOBAL_64 = 0x100, RTLD_GLOBAL_32 = 2;

    private static final int ANDROID_5 = 21;

    private final Emulator<AndroidFileIO> emulator;
    private final AndroidElfLoader loader;
    private final AndroidSyscallHandler handler;

    DynamicLinker(Emulator<AndroidFileIO> emulator, AndroidElfLoader loader, AndroidSyscallHandler handler) {
        this.emulator = emulator;
        this.loader = loader;
        this.handler = handler;
    }

    /**
     * Until Android 5 the name of a library without its directory was all that counted.
     */
    public boolean goesByName() {
        int sdk = handler.getSdk();
        return sdk != 0 && sdk < ANDROID_5;
    }

    private final List<LinkerNamespace> namespaces = new ArrayList<>(Collections.singletonList(null)); // that of the system
    private LinkerNamespace anonymous; // for code that belongs to no library

    private static final int NAMESPACE_EXEMPT = 0x8000000, NAMESPACE_ANONYMOUS = 0x10000000;

    /**
     * What an app that targets Android 6 or older gets from the system, although it is not for apps.
     */
    private static final String EXEMPT_LIBRARIES = "libandroid_runtime.so:libbinder.so:libcrypto.so:libcutils.so:libexpat.so:libgui.so:libmedia.so:"
            + "libnativehelper.so:libsqlite.so:libssl.so:libstagefright.so:libui.so:libutils.so";

    /**
     * Makes a namespace, see {@link LinkerNamespace}.
     *
     * @return what native code calls it
     */
    public int createNamespace(String name, String libraryPath, String defaultPath, long type, String permittedPath) {
        if ((type & ~(LinkerNamespace.ISOLATED | NAMESPACE_EXEMPT | NAMESPACE_ANONYMOUS)) != 0) { // as a shared one, which has the libraries of its parent
            throw new UnsupportedOperationException("android_create_namespace name=" + name + ", libraryPath=" + libraryPath + ", defaultPath=" + defaultPath + ", type=0x" + Long.toHexString(type) + ", permittedPath=" + permittedPath);
        }
        LinkerNamespace namespace = new LinkerNamespace(name, (type & LinkerNamespace.ISOLATED) != 0, libraryPath, defaultPath, permittedPath);
        namespaces.add(namespace);
        if ((type & NAMESPACE_EXEMPT) != 0) {
            namespace.link(null, EXEMPT_LIBRARIES);
        }
        if ((type & NAMESPACE_ANONYMOUS) != 0) {
            anonymous = namespace;
        }
        return namespaces.size();
    }

    /**
     * @return what native code calls the namespace of the system and of its modules
     */
    public int getSystemNamespace() {
        return 1;
    }

    /**
     * Lets the libraries of one namespace use some of another.
     *
     * @param to        0 for that of the system
     * @param libraries their names
     */
    public void linkNamespaces(int from, int to, String libraries) {
        getNamespace(from).link(to == 0 ? null : getNamespace(to), libraries);
    }

    LinkerNamespace getNamespace(int handle) {
        return namespaces.get(handle - 1);
    }

    /**
     * Where a library is: in memory already, or in a file.
     */
    private static final class Found {

        private final LinuxModule loaded;
        private final LibraryFile file;
        private final LinkerNamespace namespace;

        /**
         * @param file null when there is no such library, unless it is loaded
         */
        Found(LinuxModule loaded, LibraryFile file, LinkerNamespace namespace) {
            this.loaded = loaded;
            this.file = file;
            this.namespace = namespace;
        }
    }

    /**
     * Takes a reference to a library for native code, which it loads if need be. The caller calls the init functions.
     *
     * @param info   android_dlextinfo, null for none
     * @param caller the address of the code that asks
     * @throws LinkerException when there is no such library
     */
    public LinuxModule open(String name, int flags, Pointer info, long caller) throws LinkerException {
        LinuxModule module = (LinuxModule) loader.findModuleByAddress(caller);
        LoadOptions options = LoadOptions.read(emulator, info, this);
        return open(name, flags, options.hasNamespace() ? options : options.in(module == null ? anonymous : module.getNamespace()), module == null ? "(unknown)" : module.getLinkerPath(emulator), false);
    }

    /**
     * Takes a reference to a library of the system, which it loads if need be.
     *
     * @param callInit whether to call the init functions: the caller does otherwise
     * @throws LinkerException when there is no such library
     */
    LinuxModule open(String name, boolean callInit) throws LinkerException {
        return open(name, 0, LoadOptions.NONE, "(unknown)", callInit);
    }

    private LinuxModule open(String name, int flags, LoadOptions options, String caller, boolean callInit) throws LinkerException {
        checkFlags(flags);
        Found found = options.namespace == null ? find(name, options) : find(options.namespace, name, options, caller);
        if (found.loaded != null) {
            found.loaded.addReferenceCount();
            return found.loaded;
        }
        if (found.file == null) {
            throw new LinkerException("library \"" + name + "\" not found");
        }
        if (found.file instanceof GuestLibraryFile) {
            checkHeader((GuestLibraryFile) found.file);
        }
        if ((flags & RTLD_NOLOAD) != 0) {
            throw new LinkerException("library \"" + name + "\" wasn't loaded and RTLD_NOLOAD prevented it");
        }
        LinuxModule module = loader.loadLibrary(found.file, options.in(found.namespace), callInit);
        if ((flags & (RTLD_NODELETE | getGlobalFlag())) != 0) {
            module.setPermanent();
        }
        if ((flags & getGlobalFlag()) != 0) {
            module.setGlobal();
        }
        return module;
    }

    /**
     * Looks for a library in the namespace of the system.
     */
    private Found find(String name, LoadOptions options) throws LinkerException {
        LinuxModule loaded = findLoaded(name);
        LibraryFile file = null;
        if (loaded == null) {
            GuestLibraryFile opened = options.isFromDescriptor() ? readLibrary(name, options) : openLibrary(name);
            if (opened != null) {
                loaded = options.isForced() ? null : findSame(opened);
                file = opened;
            } else {
                loaded = loader.getModule(FilenameUtils.getName(name)); // Java may have it from anywhere
                file = loaded == null ? findLibrary(name) : null;
            }
        }
        return new Found(loaded, file, null);
    }

    /**
     * Looks for a library in a namespace, and then in those that it is linked to.
     *
     * @param user the path of the library that needs it
     */
    private Found find(LinkerNamespace namespace, String name, LoadOptions options, String user) throws LinkerException {
        if (!isPath(name)) {
            LinuxModule loaded = findLoaded(namespace, name);
            if (loaded != null) {
                return new Found(loaded, null, namespace);
            }
        }
        GuestLibraryFile opened = options.isFromDescriptor() ? readLibrary(name, options) : openLibrary(namespace, name);
        if (opened != null) {
            LinuxModule same = options.isForced() ? null : findSame(namespace, opened);
            if (same == null && !namespace.isAccessible(opened.getPath()) && !opened.getPath().startsWith("/memfd:")) {
                throw new LinkerException("library \"" + name + "\" needed or dlopened by \"" + user + "\" is not accessible for the namespace \"" + namespace + "\"");
            }
            return new Found(same, opened, namespace);
        }
        for (LinkerNamespace linked : namespace.getLinks()) {
            if (namespace.canUse(linked, name)) {
                Found found = linked == null ? find(name, options) : new Found(null, openLibrary(linked, name), linked);
                if (found.loaded != null || found.file != null) {
                    return found;
                }
            }
        }
        return new Found(null, null, namespace);
    }

    /**
     * @return the library with the name that those of the namespace find, null when none is loaded
     */
    private LinuxModule findLoaded(LinkerNamespace namespace, String name) {
        LinuxModule linked = null;
        for (LinuxModule module : loader.getModules()) {
            if (module.name.equals(name) && namespace.canUse(module)) {
                if (module.getNamespace() == namespace) {
                    return module;
                }
                linked = linked == null ? module : linked;
            }
        }
        return linked;
    }

    /**
     * @param path of the library in the guest
     * @return null when it is not loaded
     */
    public Module findModule(String path) {
        for (LinuxModule module : loader.getModules()) {
            if (path.equals(module.getLinkerPath(emulator))) {
                return module;
            }
        }
        return null;
    }

    private GuestLibraryFile openLibrary(LinkerNamespace namespace, String name) throws LinkerException {
        if (isPath(name)) {
            return openLibrary(name);
        }
        for (String directory : namespace.getDirectories()) {
            GuestLibraryFile library = openLibrary(directory + "/" + name);
            if (library != null) {
                return library;
            }
        }
        return null;
    }

    /**
     * @return the library of a namespace that is loaded from the file already, null without one
     */
    private LinuxModule findSame(LinkerNamespace namespace, GuestLibraryFile opened) {
        for (LinuxModule module : loader.getModules()) {
            if (namespace.canUse(module) && isSame(module, opened)) {
                return module;
            }
        }
        return null;
    }

    private static boolean isSame(LinuxModule module, GuestLibraryFile opened) {
        LibraryFile file = module.getLibraryFile();
        return file instanceof GuestLibraryFile ? ((GuestLibraryFile) file).isSame(opened) : file != null && file.getPath().equals(opened.getPath()) && opened.getOffset() == 0;
    }

    /**
     * Loads a library of the namespace for another one that needs it, unless it is loaded already.
     *
     * @param user the path of the other one
     * @throws LinkerException when there is no such library
     */
    LinuxModule loadNeeded(LinkerNamespace namespace, String name, String user) throws IOException {
        Found found = find(namespace, name, LoadOptions.NONE, user);
        if (found.loaded != null) {
            return found.loaded;
        }
        if (found.file == null) {
            throw new LinkerException("library \"" + name + "\" not found: needed by " + user + " in namespace " + namespace);
        }
        return loader.loadInternal(found.file, LoadOptions.NONE.in(found.namespace));
    }

    private int getGlobalFlag() {
        return emulator.is64Bit() ? RTLD_GLOBAL_64 : RTLD_GLOBAL_32;
    }

    private void checkFlags(int flags) throws LinkerException {
        int valid = 3 | getGlobalFlag(); // with RTLD_LAZY and RTLD_NOW
        if (!goesByName()) {
            valid |= RTLD_NOLOAD | RTLD_NODELETE;
        }
        if ((flags & ~valid) != 0) {
            throw new LinkerException("invalid flags to dlopen: " + Integer.toHexString(flags));
        }
    }

    private LinuxModule findLoaded(String name) {
        return isPath(name) && !goesByName() ? null : loader.getModule(FilenameUtils.getName(name));
    }

    private static boolean isPath(String name) {
        return name.indexOf('/') != -1;
    }

    private GuestLibraryFile readLibrary(String name, LoadOptions options) throws LinkerException {
        AndroidFileIO file = handler.getFileIO(options.fd);
        if (file == null) {
            throw new LinkerException("unable to stat file for the library \"" + name + "\": Bad file descriptor");
        }
        return readLibrary(file, options.getOffset());
    }

    /**
     * @return null when the name is not that of a file that native code can open
     */
    private GuestLibraryFile openLibrary(String name) throws LinkerException {
        int separator = goesByName() ? -1 : name.indexOf(ARCHIVE_SEPARATOR);
        AndroidFileIO archive = separator == -1 ? null : openFile(name.substring(0, separator));
        if (archive != null) {
            try {
                GuestLibraryFile library = readStoredLibrary(archive, name.substring(separator + ARCHIVE_SEPARATOR.length()));
                if (library != null) {
                    return library;
                }
            } finally {
                handler.closeUnused(archive);
            }
        }
        AndroidFileIO file = openFile(name);
        if (file == null) {
            return null;
        }
        try {
            return readLibrary(file, 0);
        } finally {
            handler.closeUnused(file);
        }
    }

    private AndroidFileIO openFile(String name) {
        if (!isPath(name)) {
            return null;
        }
        FileResult<AndroidFileIO> result = handler.lookup(emulator, handler.getPath(emulator, name));
        return result.isSuccess() ? result.io : null;
    }

    private static final String ARCHIVE_SEPARATOR = "!/"; // since Android 6

    /**
     * Takes a library that an APK has as it is, at the start of a page: the linker maps it from there.
     *
     * @return null when there is no such
     */
    private GuestLibraryFile readStoredLibrary(AndroidFileIO archive, String entryName) {
        ArchiveEntry entry = ArchiveEntry.find((buffer, size, offset) -> handler.pread(emulator, archive, buffer, size, offset), archive.lseek(0, FileIO.SEEK_END), entryName);
        if (entry == null || !entry.isStored() || entry.getOffset() % emulator.getPageSize() != 0) {
            return null;
        }
        String path = archive.getDescriptorPath(emulator);
        return new GuestLibraryFile(path + ARCHIVE_SEPARATOR + entryName, path, entry.read(), archive.getInode(emulator), entry.getOffset());
    }

    private GuestLibraryFile readLibrary(AndroidFileIO file, long offset) throws LinkerException {
        String path = file.getDescriptorPath(emulator);
        byte[] content = handler.readContent(emulator, file);
        if (content == null) {
            throw new LinkerException("can't read file \"" + path + "\"");
        }
        if (offset % emulator.getPageSize() != 0) {
            throw new LinkerException("file offset for the library \"" + path + "\" is not page-aligned: " + offset);
        }
        if (offset < 0) {
            throw new LinkerException("file offset for the library \"" + path + "\" is negative: " + offset);
        }
        if (offset >= content.length) {
            throw new LinkerException("file offset for the library \"" + path + "\" >= file size: " + offset + " >= " + content.length);
        }
        byte[] library = offset == 0 ? content : Arrays.copyOfRange(content, (int) offset, content.length);
        return new GuestLibraryFile(path, path, library, file.getInode(emulator), offset);
    }

    /**
     * @return the library of the system that is loaded from the file already, null without one
     */
    private LinuxModule findSame(GuestLibraryFile opened) {
        for (LinuxModule module : loader.getModules()) {
            if (module.getNamespace() == null && isSame(module, opened)) {
                return module;
            }
        }
        // One that Java loaded has the path of the device only by chance: its content tells
        LinuxModule module = loader.getModule(opened.getName());
        LibraryFile file = module == null ? null : module.getLibraryFile();
        return file == null || file instanceof GuestLibraryFile || file.getFileSize() != opened.getFileSize() || !hasContent(file, opened.getData()) ? null : module;
    }

    private static boolean hasContent(LibraryFile file, byte[] content) {
        try {
            return ByteBuffer.wrap(content).equals(file.mapBuffer());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final int HEADER_SIZE_32 = 52, HEADER_SIZE_64 = 64;
    private static final int EM_ARM = 40, EM_AARCH64 = 183;
    private static final byte[] MAGIC = {0x7f, 'E', 'L', 'F'};
    private static final int ET_DYN = 3;

    private void checkHeader(GuestLibraryFile file) throws LinkerException {
        String path = file.getPath();
        byte[] library = file.getData();
        if (library.length < (emulator.is64Bit() ? HEADER_SIZE_64 : HEADER_SIZE_32)) {
            throw new LinkerException("\"" + path + "\" is too small to be an ELF executable: only found " + library.length + " bytes");
        }
        if (!Arrays.equals(MAGIC, Arrays.copyOf(library, MAGIC.length))) {
            throw new LinkerException("\"" + path + "\" has bad ELF magic");
        }
        int bits = library[4] * 32, expected = emulator.getPointerSize() * 8;
        if (bits != expected) {
            throw new LinkerException("\"" + path + "\" is " + bits + "-bit instead of " + expected + "-bit");
        }
        int type = library[16], machine = library[18] & 0xff; // the high bytes are 0 for all there are
        if (type != ET_DYN) {
            throw new LinkerException("\"" + path + "\" has unexpected e_type: " + type);
        }
        if (machine != (emulator.is64Bit() ? EM_AARCH64 : EM_ARM)) {
            throw new LinkerException("\"" + path + "\" has unexpected e_machine: " + machine);
        }
    }

    private LibraryFile findLibrary(String name) {
        LibraryResolver resolver = loader.getLibraryResolver();
        LibraryFile file = resolver == null ? null : resolver.resolveLibrary(emulator, name);
        return file == null && (!isPath(name) || isInApp(name)) ? findLibraryOfApp(emulator, FilenameUtils.getName(name)) : file;
    }

    /**
     * @return whether the system unpacks the libraries of the app to where the path leads
     */
    private boolean isInApp(String path) {
        return path.startsWith("/data/app/") || path.startsWith("/data/data/") && path.startsWith("/lib/", path.indexOf('/', "/data/data/".length()));
    }

    /**
     * @return the library of the app that has the name, null without one
     */
    static LibraryFile findLibraryOfApp(Emulator<?> emulator, String name) {
        VM vm = ((AndroidEmulator) emulator).getDalvikVM();
        return vm == null || vm.getPackageName() == null ? null : vm.findLibrary(name);
    }

    /**
     * @return whether a library of the namespace needs it, or it is one of them itself
     */
    private boolean isVisible(LinkerNamespace namespace, LinuxModule library) {
        if (library.getNamespace() == namespace) {
            return true;
        }
        for (LinuxModule module : loader.getModules()) {
            if (module.getNamespace() == namespace && module.getNeededLibraries().contains(library)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Gives a reference to a library back.
     *
     * @return the libraries that nobody needs any longer, in the order in which their destructors are called before all are
     * {@link AndroidElfLoader#unload unloaded}, or null when there is no such handle
     */
    public List<LinuxModule> release(long handle) {
        LinuxModule module = find(handle);
        if (module == null) {
            return null;
        }
        List<LinuxModule> unused = new ArrayList<>();
        release(module, unused);
        return unused;
    }

    private static void release(LinuxModule module, List<LinuxModule> unused) {
        if (!module.release()) {
            return;
        }
        unused.add(module);
        List<Module> needed = new ArrayList<>(module.getNeededLibraries());
        Collections.reverse(needed);
        for (Module library : needed) {
            release((LinuxModule) library, unused);
        }
    }

    /**
     * Gives a reference to a library back before its init functions have run.
     */
    void discard(Module library) {
        List<LinuxModule> unused = new ArrayList<>();
        release((LinuxModule) library, unused);
        unused.forEach(loader::unload);
    }

    /**
     * Takes a library away that {@link #release} gave, once its destructors have run.
     */
    public void unload(LinuxModule module) {
        loader.unload(module);
    }

    private LinuxModule find(long handle) {
        for (LinuxModule module : loader.getModules()) {
            if (module.base == handle && !module.isVirtual()) {
                return module;
            }
        }
        for (LinuxModule module : loader.getModules()) { // one made in Java may have the same address
            if (module.base == handle) {
                return module;
            }
        }
        return null;
    }

    /**
     * @param version null for the default one
     * @param caller  the address of the code that asks, for RTLD_NEXT
     */
    public Symbol findSymbol(long handle, String name, String version, long caller) {
        long next = emulator.is64Bit() ? -1 : -2;
        if ((emulator.is64Bit() ? handle : (int) handle) != next) {
            LinuxModule user = handle == next + 1 ? (LinuxModule) loader.findModuleByAddress(caller) : null; // of RTLD_DEFAULT
            return user != null && user.getNamespace() != null ? findInNamespace(user, name, version, false) : loader.dlsym(handle, name, version);
        }
        LinuxModule module = (LinuxModule) loader.findModuleByAddress(caller);
        if (module == null) {
            return null;
        }
        if (module.getNamespace() != null) {
            return findInNamespace(module, name, version, true);
        }
        Symbol symbol = findInTree(module, name, version, module);
        for (LinuxModule other : loader.getModules()) {
            if (symbol == null && other != module) {
                symbol = other.findSymbol(name, version);
            }
        }
        return loader.callHooks(symbol, name);
    }

    /**
     * Looks in the libraries of a namespace that are there for all of them, and then in those that were loaded together with the caller.
     *
     * @param next whether to look only behind the caller
     */
    private Symbol findInNamespace(LinuxModule caller, String name, String version, boolean next) {
        boolean skipped = next;
        for (LinuxModule module : loader.getModules()) {
            Symbol symbol = skipped || !module.isGlobal() || module.getNamespace() != caller.getNamespace() ? null : module.findSymbol(name, version);
            if (symbol != null) {
                return loader.callHooks(symbol, name);
            }
            skipped &= module != caller;
        }
        return loader.callHooks(findInTree(caller.getGroupRoot(), name, version, next ? caller : null), name);
    }

    /**
     * Looks in a library, and since Android 5 in what it needs as well.
     */
    Symbol findInLibrary(LinuxModule module, String name, String version) {
        return goesByName() ? module.findSymbol(name, version) : findInTree(module, name, version, null);
    }

    /**
     * Goes breadth first. What a library of the system needs is not there for those of another namespace.
     *
     * @param except a library to leave out, null for none
     */
    private Symbol findInTree(LinuxModule root, String name, String version, LinuxModule except) {
        Queue<LinuxModule> queue = new ArrayDeque<>();
        Set<LinuxModule> seen = new HashSet<>();
        queue.add(root);
        while (!queue.isEmpty()) {
            LinuxModule module = queue.remove();
            if (!seen.add(module) || root.getNamespace() != null && !isVisible(root.getNamespace(), module)) {
                continue;
            }
            Symbol symbol = module == except ? null : module.findSymbol(name, version);
            if (symbol != null) {
                return symbol;
            }
            for (Module needed : module.getNeededLibraries()) {
                queue.add((LinuxModule) needed);
            }
        }
        return null;
    }

}
