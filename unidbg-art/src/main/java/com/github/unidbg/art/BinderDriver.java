package com.github.unidbg.art;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;

import java.util.Objects;

/**
 * The driver by which a process asks the services of the system, see linux/android/binder.h. Java code does not get here, as
 * {@link SystemServices} answers it. Native code finds the service manager alive, but nobody that answers.
 */
final class BinderDriver extends BaseAndroidFileIO implements AndroidFileIO {

    static final String PATH = "/dev/binder";

    private static final int BINDER_VERSION = 0xc0046209;
    private static final int BINDER_SET_MAX_THREADS = 0x40046205;
    private static final int BINDER_ENABLE_ONEWAY_SPAM_DETECTION = 0x40046210;
    private static final int BINDER_WRITE_READ = 0xc0306201;

    private static final int PROTOCOL_VERSION = 8;

    // binder_write_read: what the process writes, how much of it is done and where it is, and the same for what it reads
    private static final int WRITE_SIZE = 0, WRITE_CONSUMED = 8, WRITE_BUFFER = 16;
    private static final int READ_SIZE = 24, READ_CONSUMED = 32, READ_BUFFER = 40;

    private static final int BC_TRANSACTION = 0x40406300, BC_FREE_BUFFER = 0x40086303, BC_INCREFS = 0x40046304, BC_ACQUIRE = 0x40046305;
    private static final int BR_TRANSACTION_COMPLETE = 0x7206, BR_REPLY = 0x80407203;

    // binder_transaction_data
    private static final int TARGET = 0, CODE = 16, DATA_SIZE = 32, DATA = 48, TRANSACTION_SIZE = 64;

    private static final int SERVICE_MANAGER = 0;
    private static final int PING = 0x5f504e47; // _PNG

    BinderDriver(int oflags) {
        super(oflags);
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        UnidbgPointer arg = Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp));
        switch ((int) request) {
            case BINDER_VERSION:
                arg.setInt(0, PROTOCOL_VERSION);
                return 0;
            case BINDER_SET_MAX_THREADS:
            case BINDER_ENABLE_ONEWAY_SPAM_DETECTION:
                return 0;
            case BINDER_WRITE_READ:
                writeRead(arg);
                return 0;
            default:
                throw new UnsupportedOperationException("ioctl of binder: request=0x" + Long.toHexString(request) + ", argp=" + arg);
        }
    }

    private void writeRead(UnidbgPointer arg) {
        int size = arg.getInt(WRITE_SIZE);
        Pointer commands = arg.getPointer(WRITE_BUFFER);
        int replies = 0;
        for (int i = arg.getInt(WRITE_CONSUMED); i < size; ) {
            int command = commands.getInt(i);
            i += 4;
            switch (command) {
                case BC_INCREFS:
                case BC_ACQUIRE:
                    i += 4;
                    break;
                case BC_FREE_BUFFER:
                    i += 8;
                    break;
                case BC_TRANSACTION:
                    checkTransaction(commands.share(i));
                    i += TRANSACTION_SIZE;
                    replies++;
                    break;
                default:
                    throw new UnsupportedOperationException("Command 0x" + Integer.toHexString(command) + " for binder in " + Hex.encodeHexString(commands.getByteArray(0, size)));
            }
        }
        arg.setLong(WRITE_CONSUMED, size);
        if (arg.getLong(READ_SIZE) == 0) {
            return;
        }
        if (replies != 1) {
            throw new UnsupportedOperationException(replies + " replies of binder: " + Hex.encodeHexString(commands.getByteArray(0, size)));
        }
        Pointer read = arg.getPointer(READ_BUFFER);
        read.setInt(0, BR_TRANSACTION_COMPLETE);
        read.setInt(4, BR_REPLY);
        read.write(8, new byte[TRANSACTION_SIZE], 0, TRANSACTION_SIZE);
        arg.setLong(READ_CONSUMED, 8 + TRANSACTION_SIZE);
    }

    private static void checkTransaction(Pointer transaction) {
        if (transaction.getInt(TARGET) != SERVICE_MANAGER || transaction.getInt(CODE) != PING) {
            byte[] data = transaction.getPointer(DATA).getByteArray(0, transaction.getInt(DATA_SIZE));
            throw new UnsupportedOperationException("Native code asks a service of the system, which there is only for Java, handle=" + transaction.getInt(TARGET) +
                    ", code=" + transaction.getInt(CODE) + ": " + getText(data) + ", " + Hex.encodeHexString(data));
        }
    }

    /**
     * @return the letters of a parcel, which has them in UTF-16 and which tell the interface and the service
     */
    private static String getText(byte[] data) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i + 1 < data.length; i += 2) {
            text.append(data[i + 1] == 0 && data[i] >= ' ' ? (char) data[i] : '.');
        }
        return text.toString();
    }

    @Override
    protected byte[] getMmapData(long addr, long offset, int length) {
        return new byte[0]; // for what others send
    }

    @Override
    public String getPath() {
        return PATH;
    }

    @Override
    public int write(byte[] data) {
        throw new AbstractMethodError();
    }

    @Override
    public void close() {
    }

}
