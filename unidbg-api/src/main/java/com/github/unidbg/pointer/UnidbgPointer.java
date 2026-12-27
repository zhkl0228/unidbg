package com.github.unidbg.pointer;

import com.github.unidbg.Emulator;
import com.github.unidbg.InvalidMemoryAccessException;
import com.github.unidbg.Module;
import com.github.unidbg.PointerArg;
import com.github.unidbg.Utils;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.sun.jna.NativeLong;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.UnicornConst;

import java.io.ByteArrayOutputStream;
import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class UnidbgPointer extends Pointer implements PointerArg {

    private static final Logger log = LoggerFactory.getLogger(UnidbgPointer.class);

    private final Emulator<?> emulator;
    private final Backend backend;
    public final long peer;
    private final int pointerSize;

    public static long nativeValue(Pointer ptr) {
        if (ptr == null) {
            return 0L;
        }
        UnidbgPointer up = (UnidbgPointer) ptr;
        return up.emulator.is64Bit() ? up.peer : up.toUIntPeer();
    }

    public long toUIntPeer() {
        return peer & 0xffffffffL;
    }

    public int toIntPeer() {
        return (int) toUIntPeer();
    }

    private final MemoryWriteListener listener;

    UnidbgPointer(Emulator<?> emulator, byte[] data) {
        super(0);

        this.emulator = emulator;
        this.backend = data == null ? null : new ByteArrayBackend(data);
        this.peer = 0L;
        this.pointerSize = 0;
        this.listener = null;
    }

    private UnidbgPointer(Emulator<?> emulator, long peer, int pointerSize) {
        super(0);

        this.emulator = emulator;
        this.backend = emulator.getBackend();
        this.peer = peer;
        this.pointerSize = pointerSize;

        if (emulator instanceof MemoryWriteListener) {
            listener = (MemoryWriteListener) emulator;
        } else {
            listener = null;
        }
    }

    private long size;

    public UnidbgPointer setSize(long size) {
        if (size < 0) {
            throw new IllegalArgumentException("size=" + size);
        }
        this.size = size;
        return this;
    }

    public long getSize() {
        return size;
    }

    public static UnidbgPointer pointer(Emulator<?> emulator, long addr) {
        long peer = emulator.is64Bit() ? addr : addr & 0xffffffffL;
        return peer == 0 ? null : new UnidbgPointer(emulator, peer, emulator.getPointerSize());
    }

    public static UnidbgPointer pointer(Emulator<?> emulator, Number number) {
        return pointer(emulator, number.longValue());
    }

    public static UnidbgPointer register(Emulator<?> emulator, int reg) {
        return pointer(emulator, emulator.getBackend().reg_read(reg));
    }

    @Override
    public long indexOf(long offset, byte value) {
        throw new AbstractMethodError();
    }

    @Override
    public void read(long offset, byte[] buf, int index, int length) {
        byte[] data = getByteArray(offset, length);
        System.arraycopy(data, 0, buf, index, length);
    }

    @Override
    public void read(long offset, short[] buf, int index, int length) {
        getByteBuffer(offset, length * 2L).asShortBuffer().get(buf, index, length);
    }

    @Override
    public void read(long offset, char[] buf, int index, int length) {
        getByteBuffer(offset, length * 2L).asCharBuffer().get(buf, index, length);
    }

    @Override
    public void read(long offset, int[] buf, int index, int length) {
        getByteBuffer(offset, length * 4L).asIntBuffer().get(buf, index, length);
    }

    @Override
    public void read(long offset, long[] buf, int index, int length) {
        getByteBuffer(offset, length * 8L).asLongBuffer().get(buf, index, length);
    }

    @Override
    public void read(long offset, float[] buf, int index, int length) {
        getByteBuffer(offset, length * 4L).asFloatBuffer().get(buf, index, length);
    }

    @Override
    public void read(long offset, double[] buf, int index, int length) {
        getByteBuffer(offset, length * 8L).asDoubleBuffer().get(buf, index, length);
    }

    @Override
    public void read(long offset, Pointer[] buf, int index, int length) {
        throw new AbstractMethodError();
    }

    public void write(byte[] buf) {
        write(0, buf, 0, buf.length);
    }

    @Override
    public void write(long offset, byte[] buf, int index, int length) {
        if (size > 0) {
            if (offset < 0) {
                throw new IllegalArgumentException();
            }

            if (size - offset < length) {
                throw new InvalidMemoryAccessException();
            }
        }

        byte[] data;
        if (index == 0 && buf.length == length) {
            data = buf;
        } else {
            data = new byte[length];
            System.arraycopy(buf, index, data, 0, length);
        }
        long address = peer + offset;
        backend.mem_write(address, data);
        if (listener != null) {
            listener.onSystemWrite(address, data);
        }
    }

    @Override
    public void write(long offset, short[] buf, int index, int length) {
        ByteBuffer buffer = ByteBuffer.allocate(length * 2).order(ByteOrder.LITTLE_ENDIAN);
        buffer.asShortBuffer().put(buf, index, length);
        write(offset, buffer.array(), 0, buffer.capacity());
    }

    @Override
    public void write(long offset, char[] buf, int index, int length) {
        ByteBuffer buffer = ByteBuffer.allocate(length * 2).order(ByteOrder.LITTLE_ENDIAN);
        buffer.asCharBuffer().put(buf, index, length);
        write(offset, buffer.array(), 0, buffer.capacity());
    }

    @Override
    public void write(long offset, int[] buf, int index, int length) {
        ByteBuffer buffer = ByteBuffer.allocate(length * 4).order(ByteOrder.LITTLE_ENDIAN);
        buffer.asIntBuffer().put(buf, index, length);
        write(offset, buffer.array(), 0, buffer.capacity());
    }

    @Override
    public void write(long offset, long[] buf, int index, int length) {
        ByteBuffer buffer = ByteBuffer.allocate(length * 8).order(ByteOrder.LITTLE_ENDIAN);
        buffer.asLongBuffer().put(buf, index, length);
        write(offset, buffer.array(), 0, buffer.capacity());
    }

    @Override
    public void write(long offset, float[] buf, int index, int length) {
        ByteBuffer buffer = ByteBuffer.allocate(length * 4).order(ByteOrder.LITTLE_ENDIAN);
        buffer.asFloatBuffer().put(buf, index, length);
        write(offset, buffer.array(), 0, buffer.capacity());
    }

    @Override
    public void write(long offset, double[] buf, int index, int length) {
        ByteBuffer buffer = ByteBuffer.allocate(length * 8).order(ByteOrder.LITTLE_ENDIAN);
        buffer.asDoubleBuffer().put(buf, index, length);
        write(offset, buffer.array(), 0, buffer.capacity());
    }

    @Override
    public void write(long offset, Pointer[] buf, int index, int length) {
        throw new AbstractMethodError();
    }

    @Override
    public byte getByte(long offset) {
        return getByteArray(offset, 1)[0];
    }

    private long getScalar(long offset, int width) {
        if (size > 0 && offset + width > size) {
            throw new InvalidMemoryAccessException();
        }
        return backend.mem_read_value(peer + offset, width);
    }

    @Override
    public char getChar(long offset) {
        return (char) getScalar(offset, 2);
    }

    @Override
    public short getShort(long offset) {
        return (short) getScalar(offset, 2);
    }

    @Override
    public int getInt(long offset) {
        return (int) getScalar(offset, 4);
    }

    @Override
    public long getLong(long offset) {
        return getScalar(offset, 8);
    }

    @Override
    public NativeLong getNativeLong(long offset) {
        throw new AbstractMethodError();
    }

    @Override
    public float getFloat(long offset) {
        return Float.intBitsToFloat((int) getScalar(offset, 4));
    }

    @Override
    public double getDouble(long offset) {
        return Double.longBitsToDouble(getScalar(offset, 8));
    }

    @Override
    public UnidbgPointer getPointer(long offset) {
        return pointer(emulator, pointerSize == 4 ? (Number) getInt(offset) : (Number) getLong(offset));
    }

    @Override
    public byte[] getByteArray(long offset, int arraySize) {
        if (size > 0 && offset + arraySize > size) {
            throw new InvalidMemoryAccessException();
        }

        if (arraySize < 0 || arraySize >= 0x7ffffff) {
            throw new InvalidMemoryAccessException("Invalid array size: " + arraySize);
        }
        return backend.mem_read(peer + offset, arraySize);
    }

    @Override
    public int[] getIntArray(long offset, int arraySize) {
        if (arraySize < 0 || arraySize >= 0x7ffffff) {
            throw new InvalidMemoryAccessException("Invalid array size: " + arraySize);
        }

        int[] array = new int[arraySize];
        // Bound temporary memory while amortizing Java/native crossings. Do not
        // cache guest bytes: callers must observe writes made between reads.
        for (int start = 0; start < arraySize; ) {
            int count = Math.min(arraySize - start, 1024);
            byte[] data = getByteArray(offset + start * 4L, count * 4);
            for (int i = 0, position = 0; i < count; i++, position += 4) {
                array[start + i] = (data[position] & 0xff) |
                        ((data[position + 1] & 0xff) << 8) |
                        ((data[position + 2] & 0xff) << 16) |
                        (data[position + 3] << 24);
            }
            start += count;
        }
        return array;
    }

    @Override
    public ByteBuffer getByteBuffer(long offset, long length) {
        return ByteBuffer.wrap(getByteArray(offset, (int) length)).order(ByteOrder.LITTLE_ENDIAN);
    }

    @Override
    public String getWideString(long offset) {
        throw new AbstractMethodError();
    }

    @Override
    public String getString(long offset) {
        return getString(offset, "UTF-8");
    }

    @Override
    public String getString(long offset, String encoding) {
        long addr = peer + offset;
        byte[] data = readStringPart(addr);
        int length = Utils.indexOfNullTerminator(data);
        try {
            if (length < data.length) {
                return stringResult(new String(data, 0, length, encoding), length, encoding);
            }
            return readLongString(offset, addr, data, encoding);
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @return at most 16 bytes, and none of the next page, which a string that ends before does not need
     */
    private byte[] readStringPart(long addr) {
        return backend.mem_read(addr, 0x10 - (addr & 0xf));
    }

    private String readLongString(long offset, long addr, byte[] data, String encoding)
            throws UnsupportedEncodingException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(0x40);
        while (true) {
            int length = Utils.indexOfNullTerminator(data);
            baos.write(data, 0, length);
            addr += length;
            if (length < data.length) { // reach zero
                break;
            }
            if (baos.size() > 0x40000) { // 256k
                throw new IllegalStateException("buffer overflow");
            }
            if (size > 0 && offset + baos.size() > size) {
                throw new InvalidMemoryAccessException();
            }
            data = readStringPart(addr);
        }
        return stringResult(baos.toString(encoding), baos.size(), encoding);
    }

    private String stringResult(String value, int length, String encoding) {
        if (log.isDebugEnabled()) {
            log.debug("getString pointer={}, size={}, encoding={}, ret={}", this, length, encoding, value);
        }
        return value;
    }

    private void setScalar(long offset, long value, int width) {
        if (size > 0) {
            if (offset < 0) {
                throw new IllegalArgumentException();
            }
            if (size - offset < width) {
                throw new InvalidMemoryAccessException();
            }
        }
        long address = peer + offset;
        backend.mem_write_value(address, value, width);
        if (listener != null) {
            listener.onSystemWriteValue(address, value, width);
        }
    }

    @Override
    public void setMemory(long offset, long length, byte value) {
        byte[] data = new byte[(int) length];
        Arrays.fill(data, value);
        write(offset, data, 0, data.length);
    }

    @Override
    public void setByte(long offset, byte value) {
        setScalar(offset, value, 1);
    }

    @Override
    public void setShort(long offset, short value) {
        setScalar(offset, value, 2);
    }

    @Override
    public void setChar(long offset, char value) {
        setScalar(offset, value, 2);
    }

    @Override
    public void setInt(long offset, int value) {
        setScalar(offset, value, 4);
    }

    @Override
    public void setLong(long offset, long value) {
        setScalar(offset, value, 8);
    }

    @Override
    public void setNativeLong(long offset, NativeLong value) {
        throw new AbstractMethodError();
    }

    @Override
    public void setFloat(long offset, float value) {
        setScalar(offset, Float.floatToRawIntBits(value), 4);
    }

    @Override
    public void setDouble(long offset, double value) {
        setScalar(offset, Double.doubleToRawLongBits(value), 8);
    }

    @Override
    public void setPointer(long offset, Pointer pointer) {
        long value;
        if (pointer == null) {
            value = 0;
        } else {
            value = ((UnidbgPointer) pointer).peer;
        }

        if (pointerSize == 4) {
            setInt(offset, (int) value);
        } else {
            setLong(offset, value);
        }
    }

    @Override
    public void setWideString(long offset, String value) {
        throw new AbstractMethodError();
    }

    @Override
    public void setString(long offset, WString value) {
        throw new AbstractMethodError();
    }

    @Override
    public void setString(long offset, String value) {
        setString(offset, value, "UTF-8");
    }

    @Override
    public void setString(long offset, String value, String encoding) {
        try {
            byte[] data = value.getBytes(encoding);
            write(offset, Arrays.copyOf(data, data.length + 1), 0, data.length + 1);
        } catch (UnsupportedEncodingException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Override
    public UnidbgPointer share(long offset, long sz) {
        if (offset == 0L && sz == size) {
            return this;
        }

        UnidbgPointer pointer = new UnidbgPointer(emulator, peer + offset, pointerSize);
        if (size > 0) {
            if (offset > size) {
                throw new InvalidMemoryAccessException("offset=" + offset + ", size=" + size + ", peer=0x" + Long.toHexString(peer));
            }

            long newSize = size - offset;
            pointer.setSize(sz > 0 && sz < newSize ? sz : newSize);
        } else {
            pointer.setSize(sz);
        }
        return pointer;
    }

    @Override
    public String toString() {
        Memory memory = emulator == null ? null : emulator.getMemory();
        Module module = memory == null ? null : memory.findModuleByAddress(peer);
        MemoryMap memoryMap = null;
        if (memory != null) {
            for (MemoryMap mm : memory.getMemoryMap()) {
                if (peer >= mm.base && peer < mm.base + mm.size) {
                    memoryMap = mm;
                    break;
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        if (memoryMap == null) {
            sb.append("unidbg");
        } else {
            boolean none = true;
            if ((memoryMap.prot & UnicornConst.UC_PROT_READ) != 0) {
                sb.append('R');
                none = false;
            }
            if ((memoryMap.prot & UnicornConst.UC_PROT_WRITE) != 0) {
                sb.append('W');
                none = false;
            }
            if ((memoryMap.prot & UnicornConst.UC_PROT_EXEC) != 0) {
                sb.append('X');
                none = false;
            }
            if (none) {
                sb.append('N');
            }
        }
        sb.append("@0x");
        sb.append(Long.toHexString(peer));
        if (module != null) {
            sb.append("[").append(module.name).append("]0x").append(Long.toHexString(peer - module.base));
        }
        return sb.toString();
    }

    @Override
    public boolean equals(Object o) {
        if (o == this) {
            return true;
        }
        if (o == null) {
            return false;
        }
        return (o instanceof UnidbgPointer) && (((UnidbgPointer)o).peer == peer);
    }

    @Override
    public int hashCode() {
        return (int)((peer >>> 32) + (peer & 0xffffffffL));
    }

    @Override
    public Pointer getPointer() {
        return this;
    }
}
