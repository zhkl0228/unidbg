package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.zip.ZipFile;

/**
 * The code of the classes of the system that was compiled before it was shipped. The compiler has put short methods into those that call
 * them, where nobody sees that such a method gets other code. What it has put where is in the code, for stack traces, see
 * runtime/oat/oat_file.cc and runtime/oat/stack_map.h of ART in Android 16.
 */
final class CompiledCode {

    private static final Logger log = LoggerFactory.getLogger(CompiledCode.class);

    private static final String VERSION = "oat\n259\0";

    // Where the header has it, which begins with the version, see OatHeader in runtime/oat/oat.h
    private static final int DEX_FILE_COUNT = 20, DEX_FILES = 24, GENERIC_JNI_TRAMPOLINE = 48, INTERPRETER_BRIDGE = 60;

    // What the header is followed by for each dex file after its name: its version, checksum and SHA-1, and where it has what
    private static final int DEX_FILE_CLASSES = 8 + 4 + 20 + 4, DEX_FILE_SIZE = DEX_FILE_CLASSES + 9 * 4;

    // Which methods of a class have code
    private static final int ALL_COMPILED = 0, SOME_COMPILED = 1, NONE_COMPILED = 2;

    private static final int DEX_CLASS_COUNT = 96; // where the header of a dex file has it

    private final AndroidEmulator emulator;
    private final String[] classPath;
    private final Function<String, File> files;

    /**
     * @param files finds a file of the system by its path
     */
    CompiledCode(AndroidEmulator emulator, String classPath, Function<String, File> files) {
        this.emulator = emulator;
        this.classPath = classPath.split(":");
        this.files = files;
    }

    private UnidbgPointer getHeader(Module file) {
        UnidbgPointer header = Objects.requireNonNull(UnidbgPointer.pointer(emulator, file.findSymbolByName("oatdata", false).getAddress()));
        byte[] version = header.getByteArray(0, VERSION.length());
        if (!VERSION.equals(new String(version, StandardCharsets.UTF_8))) {
            throw new IllegalStateException("The compiled code of the system has another version than Android 16: " + Hex.encodeHexString(version));
        }
        return header;
    }

    private long getStub(int field) {
        UnidbgPointer header = getHeader(emulator.getMemory().findModule("boot.oat"));
        return header.peer + header.getInt(field);
    }

    /**
     * @return what a call of a native method runs that has no compiled code of its own: it calls the function as JNI wants
     */
    long getNativeStub() {
        return getStub(GENERIC_JNI_TRAMPOLINE);
    }

    private Map<String, List<Long>> callers; // what a method is in, by the method

    private static String getKey(String dexFile, int method) {
        return dexFile + " " + method;
    }

    /**
     * Lets the methods that have this one in their code run in the interpreter, which calls it, until the runtime compiles them anew. It
     * is the code that changes, and not the methods: one whose class is not initialized gets its code only when that happens.
     *
     * @param dexFile that has the method
     * @param method  its number there
     */
    void separate(String dexFile, int method) {
        if (callers == null) {
            long start = System.currentTimeMillis();
            callers = new HashMap<>();
            readFiles();
            log.debug("Methods in other ones: {}, offset={}ms", callers.size(), System.currentTimeMillis() - start);
        }
        List<Long> codes = callers.remove(getKey(dexFile, method));
        if (codes == null) {
            return;
        }
        codes.forEach(this::interpret);
        log.debug("Method {} of {} was in {} other ones", method, dexFile, codes.size());
    }

    /**
     * @return what a call of a method runs that has no compiled code
     */
    long getInterpreter() {
        return getStub(INTERPRETER_BRIDGE);
    }

    /**
     * @param code that methods have, which the interpreter runs from now on
     */
    void interpret(long code) {
        Objects.requireNonNull(UnidbgPointer.pointer(emulator, code)).setInt(0, encodeBranch(getInterpreter() - code));
    }

    private static final int BRANCH = 0x14000000, BRANCH_BITS = 26;

    /**
     * Has the size of one instruction, as the shortest code has no more than two before that of the next method.
     */
    private static int encodeBranch(long distance) {
        long instructions = distance / 4;
        if (Math.abs(instructions) >= 1 << (BRANCH_BITS - 1)) {
            throw new IllegalStateException("The interpreter is too far away: 0x" + Long.toHexString(distance));
        }
        return BRANCH | (int) instructions & (1 << BRANCH_BITS) - 1;
    }

    /**
     * A dex file that has compiled code.
     */
    private static final class DexFile {
        private final String name;
        private final ByteBuffer data; // of the file with the code
        private final long address; // of that
        private final int classes; // where the data has the positions of the classes

        private DexFile(String name, ByteBuffer data, long address, int classes) {
            this.name = name;
            this.data = data;
            this.address = address;
            this.classes = classes;
        }
    }

    private void readFiles() {
        List<DexFile> dexFiles = new ArrayList<>(); // of all of them, as code numbers them
        for (int i = 0; i < classPath.length; i++) {
            String name = new File(classPath[i]).getName();
            Module file = emulator.getMemory().findModule(i == 0 ? "boot.oat" : "boot-" + name.substring(0, name.lastIndexOf('.')) + ".oat");
            if (file == null) { // The rest is in the last file, which has no compiled code
                break;
            }
            readFile(file, dexFiles);
        }
        for (DexFile dexFile : dexFiles) {
            int count = getClassCount(dexFile.name);
            for (int i = 0; i < count; i++) {
                readClass(dexFile, dexFile.data.getInt(dexFile.classes + i * 4), dexFiles);
            }
        }
    }

    private void readFile(Module file, List<DexFile> dexFiles) {
        UnidbgPointer header = getHeader(file);
        int size = (int) (file.findSymbolByName("oatlastword", false).getAddress() + 4 - header.peer);
        ByteBuffer data = ByteBuffer.wrap(header.getByteArray(0, size)).order(ByteOrder.LITTLE_ENDIAN);
        int count = data.getInt(DEX_FILE_COUNT), position = data.getInt(DEX_FILES);
        for (int i = 0; i < count; i++) {
            byte[] name = new byte[data.getInt(position)];
            data.position(position + 4);
            data.get(name);
            position += 4 + name.length;
            dexFiles.add(new DexFile(new String(name, StandardCharsets.UTF_8), data, header.peer, data.getInt(position + DEX_FILE_CLASSES)));
            position += DEX_FILE_SIZE;
        }
    }

    private int getClassCount(String dexFile) {
        int separator = dexFile.indexOf('!');
        File file = files.apply(separator == -1 ? dexFile : dexFile.substring(0, separator));
        try (ZipFile zip = new ZipFile(file); InputStream dex = zip.getInputStream(zip.getEntry(separator == -1 ? "classes.dex" : dexFile.substring(separator + 1)))) {
            byte[] header = new byte[DEX_CLASS_COUNT + 4];
            new DataInputStream(dex).readFully(header);
            return ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).getInt(DEX_CLASS_COUNT);
        } catch (IOException e) {
            throw new UncheckedIOException("Read " + dexFile, e);
        }
    }

    private void readClass(DexFile dexFile, int position, List<DexFile> dexFiles) {
        ByteBuffer data = dexFile.data;
        int type = data.getShort(position + 2);
        if (type == NONE_COMPILED) {
            return;
        }
        int count = data.getInt(position + 4);
        position += 8;
        if (type == SOME_COMPILED) {
            int compiled = 0;
            for (int i = 0; i < count; i += Integer.SIZE, position += 4) {
                compiled += Integer.bitCount(data.getInt(position));
            }
            count = compiled;
        } else if (type != ALL_COMPILED) {
            throw new IllegalStateException("Compiled methods of a class: type=" + type + ", count=" + count);
        }
        for (int i = 0; i < count; i++) {
            int code = data.getInt(position + i * 4);
            for (int[] method : new CodeInfo(data, code - data.getInt(code - 4)).readMethods()) {
                DexFile declaring = method[1] == CodeInfo.SAME_DEX_FILE ? dexFile : dexFiles.get(method[1]);
                callers.computeIfAbsent(getKey(declaring.name, method[0]), _key -> new ArrayList<>()).add(dexFile.address + code);
            }
        }
    }

    /**
     * What the compiler has written down about the code of a method: numbers of as many bits as they need, one after the other.
     */
    private static final class CodeInfo {

        static final int SAME_DEX_FILE = -1; // as that of the method which was compiled

        private static final int HEADER_SIZE = 7, TABLES = 6; // which tables there are is the last number of the header

        private static final int[] COLUMNS = {8, 2, 1, 6, 3}; // of the tables up to that with the methods, which others follow
        private static final int METHODS = 4;

        private final ByteBuffer data;
        private long position; // in bits

        CodeInfo(ByteBuffer data, int position) {
            this.data = data;
            this.position = position * 8L;
        }

        private int read(int bits) {
            int value = 0;
            for (int i = 0; i < bits; i++, position++) {
                value |= (data.get((int) (position >> 3)) >> (position & 7) & 1) << i;
            }
            return value;
        }

        private static final int LARGEST_SHORT = 11; // a larger one tells how many bytes the number has that follows

        private int readRest(int value) {
            return value <= LARGEST_SHORT ? value : read((value - LARGEST_SHORT) * 8);
        }

        /**
         * @return numbers of which the short ones come first
         */
        private int[] readNumbers(int count) {
            int[] values = new int[count];
            for (int i = 0; i < count; i++) {
                values[i] = read(4);
            }
            for (int i = 0; i < count; i++) {
                values[i] = readRest(values[i]);
            }
            return values;
        }

        /**
         * @return the methods that are in the code: the number of each one, and that of its dex file in the class path
         */
        List<int[]> readMethods() {
            int tables = readNumbers(HEADER_SIZE)[TABLES];
            if ((tables >> METHODS & 1) == 0) {
                return Collections.emptyList();
            }
            for (int i = 0; ; i++) {
                if ((tables >> i & 1) == 0) {
                    continue;
                }
                long start = position;
                boolean shared = (tables >> (TABLE_COUNT + i) & 1) != 0;
                if (shared) { // with other code, which has it before
                    start -= readRest(read(4));
                }
                if (i == METHODS) {
                    position = start;
                    return readMethodTable();
                }
                if (!shared) {
                    int[] header = readNumbers(1 + COLUMNS[i]);
                    long rowBits = 0;
                    for (int j = 1; j < header.length; j++) {
                        rowBits += header[j];
                    }
                    position += header[0] * rowBits;
                }
            }
        }

        private static final int TABLE_COUNT = 8;

        private static final int KIND_BOOT_CLASS_PATH = 0;

        private List<int[]> readMethodTable() {
            int[] header = readNumbers(1 + COLUMNS[METHODS]);
            List<int[]> methods = new ArrayList<>(header[0]);
            for (int i = 0; i < header[0]; i++) {
                int method = read(header[1]) - 1, kind = read(header[2]) - 1, dexFile = read(header[3]) - 1; // so -1 takes no bits
                if (dexFile != SAME_DEX_FILE && kind != KIND_BOOT_CLASS_PATH) {
                    throw new IllegalStateException("A method in the code of another one: method=" + method + ", kind=" + kind + ", dexFile=" + dexFile);
                }
                methods.add(new int[]{method, dexFile});
            }
            return methods;
        }

    }

}
