package com.github.unidbg.debugger.gdb;

import com.github.unidbg.Emulator;
import com.github.unidbg.Family;
import com.github.unidbg.Module;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * An lldb server: connect with <code>gdb-remote 1234</code>. The target stops at the first instruction it runs
 * after the attach, and waits for the client there.
 * <p>
 * Besides the packets of gdb, it tells lldb the architecture of the target, the memory regions and the loaded modules.
 * lldb reads the symbols of a module only from a file: each module is written to a directory of the system's temporary
 * directory, named by the digest of its bytes, and listed by that path.
 */
public final class LldbServer extends GdbRemoteServer {

    /**
     * lldb names no default port; 1234 is the one of the remote debugging guide of lldb (lldb-server g :1234).
     */
    public static final int DEFAULT_PORT = 1234;

    /**
     * Packets of lldb left unsupported, which it is told with the empty reply.
     */
    private static final Set<String> UNSUPPORTED_PACKETS = new HashSet<>();

    static {
        Collections.addAll(UNSUPPORTED_PACKETS,
                "QThreadSuffixSupported", // Without it lldb selects the thread with Hg
                "QListThreadsInStopReply",
                "qVAttachOrWaitSupported",
                "QEnableErrorStrings",
                "qStructuredDataPlugins",
                "qShlibInfoAddr", // The modules come from the library list
                "x0,0", // Without binary memory reads lldb reads with m
                "jThreadsInfo",
                "jThreadExtendedInfo:",
                "qSymbol::",
                "qOffsets");
    }

    private static final Logger log = LoggerFactory.getLogger(LldbServer.class);

    private static final String MEMORY_REGION_INFO = "qMemoryRegionInfo:";
    private static final String ALLOCATE_MEMORY = "_M";

    private static final File MODULE_DIR = new File(System.getProperty("java.io.tmpdir"), "unidbg-lldb");

    private static final int FAT_MAGIC = 0xcafebabe;
    private static final int MH_MAGIC = 0xfeedface;
    private static final int MH_MAGIC_64 = 0xfeedfacf;
    private static final int MH_EXECUTE = 2;
    private static final int MH_BUNDLE = 8;

    private final String triple;

    /**
     * Lists the modules as the dynamic linker does: by load bias on Android, an SVR4 one, and by the address of
     * the Mach-O header on iOS.
     */
    private final boolean svr4;
    private final String librariesRead;

    /**
     * The files of the modules, on this host: none for a module made in Java.
     */
    private final Map<Module, File> moduleFiles = new IdentityHashMap<>();

    /**
     * The modules the client was last told of, on the emulation thread.
     */
    private Set<Module> reportedModules = Collections.emptySet();

    /**
     * The client knows the modules of {@link #reportedModules}: a new client knows none.
     */
    private volatile boolean modulesReported;

    public LldbServer(Emulator<?> emulator) {
        super(emulator, DEFAULT_PORT);

        // The triple names no OS. For Linux and iOS lldb follows the structures of the dynamic linker in memory, which
        // unidbg does not keep, and for iOS clears on attach the modules listed here. With no OS lldb takes the modules
        // as listed, matches them whatever OS their files name, and evaluates expressions without running code in the
        // target. The vendor still picks the ABI.
        Family family = emulator.getFamily();
        switch (family) {
            case Android32:
                triple = "armv7-unknown";
                svr4 = true;
                break;
            case Android64:
                triple = "aarch64-unknown";
                svr4 = true;
                break;
            case iOS:
                triple = emulator.is64Bit() ? "arm64-apple" : "armv7-apple";
                svr4 = false;
                break;
            default:
                throw new IllegalStateException("Unknown family: " + family);
        }
        librariesRead = svr4 ? "qXfer:libraries-svr4:read::" : "qXfer:libraries:read::";
        startServer();
    }

    @Override
    protected String supportedFeatures() {
        return super.supportedFeatures() + (svr4 ? ";qXfer:libraries-svr4:read+" : ";qXfer:libraries:read+");
    }

    @Override
    protected void onDebuggerConnected() {
        super.onDebuggerConnected();
        modulesReported = false;
    }

    /**
     * Tells the client when the modules changed since it was last told, which then reads their list.
     */
    @Override
    protected String stopReplyExtras() {
        Set<Module> modules = Collections.newSetFromMap(new IdentityHashMap<>());
        modules.addAll(emulator.getMemory().getLoadedModules());
        if (modulesReported && modules.equals(reportedModules)) {
            return "";
        }
        reportedModules = modules;
        modulesReported = true;
        return "library:;";
    }

    /**
     * The numbers of eh_frame and DWARF, by which the unwind plans of the modules name the registers: without them
     * lldb cannot follow the compact unwind of a Mach-O module, which saves the return address as pc. On both
     * architectures they are the numbers of the target description.
     */
    @Override
    protected String registerAttributes(int regnum, Register register) {
        return " ehframe_regnum=\"" + regnum + "\" dwarf_regnum=\"" + regnum + "\"";
    }

    @Override
    protected boolean isUnknownPacket(String packet) {
        return super.isUnknownPacket(packet) && !UNSUPPORTED_PACKETS.contains(packet);
    }

    @Override
    protected String serveExtraPacket(String packet) {
        if (packet.startsWith(ALLOCATE_MEMORY)) {
            // Memory to run expressions in, which lldb asks for only when it would run code in the target: with no OS
            // it does not. Refused with an error, not left unsupported, for which lldb calls mmap in the target.
            log.warn("Refused to allocate memory for lldb: {}", packet);
            return "E01";
        }
        switch (packet) {
            case "qHostInfo":
                return "triple:" + hex(triple) + ";ptrsize:" + emulator.getPointerSize() + ";endian:little;";
            case "qProcessInfo":
                return "pid:" + Integer.toHexString(emulator.getPid()) + ";triple:" + hex(triple) +
                        ";ptrsize:" + emulator.getPointerSize() + ";endian:little;";
            default:
                return null;
        }
    }

    @Override
    protected boolean isExtraTargetPacket(String packet) {
        return packet.startsWith(MEMORY_REGION_INFO) || packet.startsWith(librariesRead);
    }

    @Override
    protected String serveExtraTargetPacket(String packet) {
        if (packet.startsWith(MEMORY_REGION_INFO)) {
            return memoryRegionInfo(Long.parseUnsignedLong(packet.substring(MEMORY_REGION_INFO.length()), 16));
        }
        if (packet.startsWith(librariesRead)) {
            return readXfer(libraryList(), packet.substring(librariesRead.length()));
        }
        return super.serveExtraTargetPacket(packet);
    }

    /**
     * The region the address is in: a mapped one with its permissions, or the gap up to the next one.
     */
    private String memoryRegionInfo(long address) {
        Memory memory = emulator.getMemory();
        List<long[]> regions = new ArrayList<>();
        for (MemoryMap map : memory.getMemoryMap()) {
            regions.add(new long[]{map.base, map.size, map.prot});
        }
        // The main stack, and the page a call made by unidbg returns to, are mapped apart from the maps
        regions.add(new long[]{Memory.STACK_BASE - memory.getStackSize(), memory.getStackSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE});
        regions.add(new long[]{emulator.getReturnAddress(), emulator.getPageAlign(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC});
        regions.sort((r1, r2) -> Long.compareUnsigned(r1[0], r2[0]));

        long gapStart = 0;
        for (long[] region : regions) {
            long base = region[0];
            long size = region[1];
            if (Long.compareUnsigned(address, base) < 0) {
                return "start:" + Long.toHexString(gapStart) + ";size:" + Long.toHexString(base - gapStart) + ";";
            }
            if (Long.compareUnsigned(address, base + size) < 0) {
                int prot = (int) region[2];
                StringBuilder builder = new StringBuilder();
                builder.append("start:").append(Long.toHexString(base)).append(";size:").append(Long.toHexString(size)).append(";permissions:");
                builder.append((prot & UnicornConst.UC_PROT_READ) != 0 ? 'r' : '-');
                builder.append((prot & UnicornConst.UC_PROT_WRITE) != 0 ? 'w' : '-');
                builder.append((prot & UnicornConst.UC_PROT_EXEC) != 0 ? 'x' : '-');
                builder.append(';');
                Module module = memory.findModuleByAddress(base);
                if (module != null) {
                    builder.append("name:").append(hex(module.getPath())).append(';');
                }
                return builder.toString();
            }
            gapStart = base + size;
        }
        return "start:" + Long.toHexString(gapStart) + ";size:" + Long.toHexString(-gapStart) + ";";
    }

    /**
     * The loaded modules that have a file, by the path of their file on this host.
     */
    private String libraryList() {
        List<Module> modules = new ArrayList<>(emulator.getMemory().getLoadedModules());
        modules.sort((m1, m2) -> Long.compareUnsigned(m1.base, m2.base));
        StringBuilder builder = new StringBuilder(svr4 ? "<library-list-svr4 version=\"1.0\">" : "<library-list version=\"1.0\">");
        for (Module module : modules) {
            File file = moduleFile(module);
            if (file == null) {
                continue;
            }
            builder.append("<library name=\"").append(escapeXml(file.getAbsolutePath())).append('"');
            if (svr4) { // The load bias: what the addresses in the file are moved by
                builder.append(" l_addr=\"0x").append(Long.toHexString(module.base)).append("\"/>");
            } else { // The address of the Mach-O header: lldb takes away the address the file gives it
                builder.append("><section address=\"0x").append(Long.toHexString(module.getBaseHeader())).append("\"/></library>");
            }
        }
        builder.append(svr4 ? "</library-list-svr4>" : "</library-list>");
        return builder.toString();
    }

    /**
     * The file on this host with the bytes the module was loaded from, written on first use; null for a module made
     * in Java.
     */
    private File moduleFile(Module module) {
        if (moduleFiles.containsKey(module)) {
            return moduleFiles.get(module);
        }
        LibraryFile libraryFile = module.getLibraryFile();
        File file = null;
        if (libraryFile != null) {
            try {
                ByteBuffer buffer = libraryFile.mapBuffer().duplicate();
                byte[] data = new byte[buffer.remaining()];
                buffer.get(data);
                if (!svr4) {
                    markExecutableAsBundle(data);
                }
                file = new File(new File(MODULE_DIR, DigestUtils.sha1Hex(data)), FilenameUtils.getName(module.getPath()));
                if (file.length() != data.length) { // Absent, or cut short by a write that did not finish
                    FileUtils.writeByteArrayToFile(file, data);
                }
            } catch (IOException e) {
                throw new IllegalStateException("Write the file of module " + module.name, e);
            }
        }
        moduleFiles.put(module, file);
        return file;
    }

    /**
     * Marks a Mach-O executable a bundle, in each architecture of a fat file. lldb takes an executable it is listed for
     * the main file of the target, and setting that drops the load address of every module: ProcessGDBRemote::LoadModules
     * calls Target::SetExecutableModule, which clears the section load list. lldb places a bundle at its listed address
     * like any library, which is where unidbg loads an executable: at the addresses of its file.
     */
    private static void markExecutableAsBundle(byte[] data) {
        ByteBuffer buffer = ByteBuffer.wrap(data); // The fat header is big endian
        if (buffer.getInt(0) == FAT_MAGIC) {
            int count = buffer.getInt(4);
            for (int i = 0; i < count; i++) {
                markThinExecutableAsBundle(data, buffer.getInt(8 + 20 * i + 8)); // fat_arch: cputype, cpusubtype, offset
            }
        } else {
            markThinExecutableAsBundle(data, 0);
        }
    }

    private static void markThinExecutableAsBundle(byte[] data, int offset) {
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int magic = buffer.getInt(offset);
        if (magic != MH_MAGIC && magic != MH_MAGIC_64) {
            throw new IllegalStateException("Unknown Mach-O magic 0x" + Integer.toHexString(magic) + " at 0x" + Integer.toHexString(offset) +
                    ": " + Hex.encodeHexString(Arrays.copyOfRange(data, offset, Math.min(data.length, offset + 32))));
        }
        if (buffer.getInt(offset + 12) == MH_EXECUTE) { // mach_header: magic, cputype, cpusubtype, filetype
            buffer.putInt(offset + 12, MH_BUNDLE);
        }
    }

    private static String escapeXml(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String hex(String text) {
        return Hex.encodeHexString(text.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public String toString() {
        return "lldb";
    }
}
