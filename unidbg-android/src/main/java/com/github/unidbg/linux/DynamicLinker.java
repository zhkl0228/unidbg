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

    /**
     * Takes a reference to a library, which it loads if need be.
     *
     * @param callInit whether to call the init functions: the caller does otherwise
     * @throws LinkerException when there is no such library
     */
    public LinuxModule open(String name, int flags, LoadOptions options, boolean callInit) throws LinkerException {
        checkFlags(flags);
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
        if (loaded != null) {
            loaded.addReferenceCount();
            return loaded;
        }
        if (file == null) {
            throw new LinkerException("library \"" + name + "\" not found");
        }
        if (file instanceof GuestLibraryFile) {
            checkHeader((GuestLibraryFile) file);
        }
        if ((flags & RTLD_NOLOAD) != 0) {
            throw new LinkerException("library \"" + name + "\" wasn't loaded and RTLD_NOLOAD prevented it");
        }
        LinuxModule module = loader.loadLibrary(file, options, callInit);
        if ((flags & (RTLD_NODELETE | getGlobalFlag())) != 0) {
            module.setPermanent();
        }
        return module;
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
        String path = AndroidSyscallHandler.getDescriptorPath(emulator, archive);
        return new GuestLibraryFile(path + ARCHIVE_SEPARATOR + entryName, path, entry.read(), archive.getInode(emulator), entry.getOffset());
    }

    private GuestLibraryFile readLibrary(AndroidFileIO file, long offset) throws LinkerException {
        String path = AndroidSyscallHandler.getDescriptorPath(emulator, file);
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
     * @return the library that is loaded from the file already, null without one
     */
    private LinuxModule findSame(GuestLibraryFile opened) {
        for (LinuxModule module : loader.getModules()) {
            LibraryFile file = module.getLibraryFile();
            if (file instanceof GuestLibraryFile ? ((GuestLibraryFile) file).isSame(opened) : file != null && file.getPath().equals(opened.getPath()) && opened.getOffset() == 0) {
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
            return loader.dlsym(handle, name, version);
        }
        LinuxModule module = (LinuxModule) loader.findModuleByAddress(caller);
        if (module == null) {
            return null;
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
     * Looks in a library, and since Android 5 in what it needs as well.
     */
    Symbol findInLibrary(LinuxModule module, String name, String version) {
        return goesByName() ? module.findSymbol(name, version) : findInTree(module, name, version, null);
    }

    /**
     * Goes breadth first.
     *
     * @param except a library to leave out, null for none
     */
    private static Symbol findInTree(LinuxModule root, String name, String version, LinuxModule except) {
        Queue<LinuxModule> queue = new ArrayDeque<>();
        Set<LinuxModule> seen = new HashSet<>();
        queue.add(root);
        while (!queue.isEmpty()) {
            LinuxModule module = queue.remove();
            if (!seen.add(module)) {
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
