package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.Inode;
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
            AndroidFileIO opened = options.isFromDescriptor() ? handler.getFileIO(options.fd) : openFile(name);
            if (opened != null) {
                try {
                    String path = handler.getDescriptorPath(emulator, opened);
                    byte[] content = readContent(path, opened);
                    Inode inode = opened.getInode(emulator);
                    loaded = options.isForced() ? null : findSame(path, content, inode, options.getOffset());
                    file = loaded == null ? createLibraryFile(path, content, inode, options.getOffset()) : null;
                } finally {
                    handler.closeUnused(opened);
                }
            } else if (options.isFromDescriptor()) {
                throw new LinkerException("unable to stat file for the library \"" + name + "\": Bad file descriptor");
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

    /**
     * @return null when the name is not that of a file that native code can open
     */
    private AndroidFileIO openFile(String name) {
        if (!isPath(name)) {
            return null;
        }
        FileResult<AndroidFileIO> result = handler.lookup(emulator, handler.getPath(emulator, name));
        return result.isSuccess() ? result.io : null;
    }

    private byte[] readContent(String path, AndroidFileIO file) throws LinkerException {
        byte[] content = ((AndroidSyscallHandler) emulator.getSyscallHandler()).readContent(emulator, file);
        if (content == null) {
            throw new LinkerException("can't read file \"" + path + "\"");
        }
        return content;
    }

    /**
     * @return the library that is loaded from the file already, null without one
     */
    private LinuxModule findSame(String path, byte[] content, Inode inode, long offset) {
        for (LinuxModule module : loader.getModules()) {
            LibraryFile file = module.getLibraryFile();
            if (file instanceof GuestLibraryFile ? ((GuestLibraryFile) file).isSame(path, inode, offset) : file != null && offset == 0 && file.getPath().equals(path)) {
                return module;
            }
        }
        // One that Java loaded has the path of the device only by chance: its content tells
        LinuxModule module = loader.getModule(FilenameUtils.getName(path));
        LibraryFile file = module == null ? null : module.getLibraryFile();
        return file == null || file instanceof GuestLibraryFile || offset != 0 || file.getFileSize() != content.length || !hasContent(file, content) ? null : module;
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

    private LibraryFile createLibraryFile(String path, byte[] content, Inode inode, long offset) throws LinkerException {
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
        checkHeader(path, library);
        return new GuestLibraryFile(path, library, inode, offset);
    }

    private void checkHeader(String path, byte[] library) throws LinkerException {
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
    public void unload(long handle) {
        loader.unload(find(handle));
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
     * @param caller the address of the code that asks, for RTLD_NEXT
     */
    public Symbol findSymbol(long handle, String name, long caller) {
        long next = emulator.is64Bit() ? -1 : -2;
        if ((emulator.is64Bit() ? handle : (int) handle) != next) {
            return loader.dlsym(handle, name);
        }
        LinuxModule module = (LinuxModule) loader.findModuleByAddress(caller);
        if (module == null) {
            return null;
        }
        Symbol symbol = findInTree(module, name, module);
        for (LinuxModule other : loader.getModules()) {
            if (symbol == null && other != module) {
                symbol = other.findSymbolByName(name, false);
            }
        }
        return loader.callHooks(symbol, name);
    }

    /**
     * Looks in a library, and since Android 5 in what it needs as well.
     */
    Symbol findInLibrary(LinuxModule module, String name) {
        return goesByName() ? module.findSymbolByName(name, false) : findInTree(module, name, null);
    }

    /**
     * Goes breadth first.
     *
     * @param except a library to leave out, null for none
     */
    private static Symbol findInTree(LinuxModule root, String name, LinuxModule except) {
        Queue<LinuxModule> queue = new ArrayDeque<>();
        Set<LinuxModule> seen = new HashSet<>();
        queue.add(root);
        while (!queue.isEmpty()) {
            LinuxModule module = queue.remove();
            if (!seen.add(module)) {
                continue;
            }
            Symbol symbol = module == except ? null : module.findSymbolByName(name, false);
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
