package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * What a message has besides its data, which native code gives and gets as struct cmsghdr: on a local socket files, and who
 * sent it.
 */
public final class Ancillary {

    private static final int SCM_RIGHTS = 1, SCM_CREDENTIALS = 2;
    private static final int MAX_FILES = 253;
    private static final int CREDENTIALS_SIZE = 12; // of a struct ucred: pid, uid and gid

    private final List<AndroidFileIO> files = new ArrayList<>();
    private int[] credentials;
    private byte[] sender = {}; // the name of the socket, for a datagram

    /**
     * Has the files itself, which this does not have any more unless it keeps them.
     */
    Ancillary take(boolean keep) {
        Ancillary taken = new Ancillary();
        taken.files.addAll(files);
        taken.credentials = credentials;
        taken.sender = sender;
        if (!keep) {
            files.clear();
        }
        return taken;
    }

    /**
     * A struct cmsghdr has the size as one of a pointer, the level and the type. What is behind it starts and ends aligned.
     */
    private static int getHeaderSize(Emulator<?> emulator) {
        return emulator.getPointerSize() + 8;
    }

    private static int align(Emulator<?> emulator, int size) {
        return (int) ARM.alignSize(size, emulator.getPointerSize());
    }

    /**
     * Reads the control data for a local socket.
     *
     * @return 0, or a negative errno
     */
    public int read(Emulator<?> emulator, byte[] control) {
        AndroidSyscallHandler handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
        int headerSize = getHeaderSize(emulator);
        ByteBuffer buffer = ByteBuffer.wrap(control).order(ByteOrder.LITTLE_ENDIAN);
        for (int position = 0; position + headerSize <= control.length; ) {
            long size = emulator.is64Bit() ? buffer.getLong(position) : buffer.getInt(position) & 0xffffffffL;
            if (size < headerSize || size > control.length - position) {
                return -UnixEmulator.EINVAL;
            }
            buffer.position(position + headerSize);
            buffer.limit(position + (int) size);
            int level = buffer.getInt(position + headerSize - 8), type = buffer.getInt(position + headerSize - 4);
            int ret = level == SocketIO.SOL_SOCKET ? read(handler, emulator, type, buffer) : 0;
            if (ret != 0) {
                return ret;
            }
            buffer.limit(control.length);
            position += align(emulator, (int) size);
        }
        return 0;
    }

    private int read(AndroidSyscallHandler handler, Emulator<?> emulator, int type, ByteBuffer data) {
        switch (type) {
            case SCM_RIGHTS:
                if (files.size() + data.remaining() / 4 > MAX_FILES) {
                    return -UnixEmulator.EINVAL;
                }
                while (data.remaining() >= 4) {
                    AndroidFileIO file = handler.getFileIO(data.getInt());
                    if (file == null) {
                        return -UnixEmulator.EBADF;
                    }
                    files.add(file);
                }
                return 0;
            case SCM_CREDENTIALS:
                if (data.remaining() != CREDENTIALS_SIZE) {
                    return -UnixEmulator.EINVAL;
                }
                credentials = new int[]{data.getInt(), data.getInt(), data.getInt()};
                boolean own = credentials[0] == emulator.getPid() && credentials[1] == handler.getCredentials().getUid() && credentials[2] == handler.getCredentials().getGid();
                return own || handler.getCredentials().isRoot() ? 0 : -UnixEmulator.EPERM;
            default:
                return -UnixEmulator.EINVAL;
        }
    }

    /**
     * Checks the control data for a socket of the internet, for which that of a local one means nothing.
     *
     * @return 0, or a negative errno
     * @throws UnsupportedOperationException for data about the packet, such as its address
     */
    static int checkOther(Emulator<?> emulator, SocketIO socket, byte[] control) {
        int headerSize = getHeaderSize(emulator);
        ByteBuffer buffer = ByteBuffer.wrap(control).order(ByteOrder.LITTLE_ENDIAN);
        if (control.length < headerSize) {
            return 0;
        }
        int level = buffer.getInt(headerSize - 8), type = buffer.getInt(headerSize - 4);
        if (level != SocketIO.SOL_SOCKET) {
            throw new UnsupportedOperationException("sendmsg file=" + socket + ", control=" + Hex.encodeHexString(control));
        }
        return type == SCM_RIGHTS || type == SCM_CREDENTIALS ? 0 : -UnixEmulator.EINVAL;
    }

    List<AndroidFileIO> getFiles() {
        return files;
    }

    boolean hasFiles() {
        return !files.isEmpty();
    }

    void setCredentials(int... credentials) {
        if (this.credentials == null) {
            this.credentials = credentials;
        }
    }

    byte[] getSender() {
        return sender;
    }

    void setSender(byte[] sender) {
        this.sender = sender;
    }

    /**
     * What a receive took from the queue.
     */
    static final class Received {

        private final Emulator<?> emulator;
        private final AndroidSyscallHandler handler;
        private final Ancillary ancillary;
        private final boolean peek;

        /**
         * @param peek whether the queue still has it
         */
        Received(Emulator<?> emulator, Ancillary ancillary, boolean peek) {
            this.emulator = emulator;
            this.handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
            this.ancillary = ancillary;
            this.peek = peek;
        }

        boolean hasFiles() {
            return ancillary.hasFiles();
        }

        /**
         * Closes the files, for a call that cannot give them.
         */
        void drop() {
            drop(ancillary.files);
        }

        private void drop(List<AndroidFileIO> files) {
            if (!peek) {
                handler.dropFiles(new ArrayList<>(files));
            }
        }

        private Pointer control; // null for none
        private int size;
        private int written;
        private boolean truncated;

        /**
         * Gives the guest descriptors for the files, as far as it has space for them. The others are closed.
         *
         * @param control         can be null
         * @param size            of the control data that the guest has space for
         * @param withCredentials SO_PASSCRED of the socket
         * @param closeOnExec     for the new descriptors
         */
        void write(Pointer control, int size, boolean withCredentials, boolean closeOnExec) {
            this.control = control;
            this.size = control == null ? 0 : size;
            if (withCredentials) {
                byte[] data = SocketOptions.toBytes(ancillary.credentials);
                truncated = getSpace() < data.length;
                if (hasSpaceForHeader()) {
                    int length = Math.min(data.length, getSpace());
                    control.write(written + getHeaderSize(emulator), data, 0, length);
                    writeHeader(SCM_CREDENTIALS, length);
                }
            }
            int count = Math.min(getSpace() / 4, ancillary.files.size());
            for (int i = 0; i < count; i++) {
                AndroidFileIO file = ancillary.files.get(i);
                int fd = peek ? handler.addFileIO(file) : handler.receiveFile(file);
                handler.setCloseOnExec(fd, closeOnExec);
                control.setInt(written + getHeaderSize(emulator) + i * 4L, fd);
            }
            truncated |= count < ancillary.files.size();
            drop(ancillary.files.subList(count, ancillary.files.size()));
            if (count > 0) {
                writeHeader(SCM_RIGHTS, count * 4);
            }
        }

        private boolean hasSpaceForHeader() {
            return size - written >= getHeaderSize(emulator);
        }

        private int getSpace() {
            return Math.max(size - written - getHeaderSize(emulator), 0);
        }

        private void writeHeader(int type, int length) {
            int pointerSize = emulator.getPointerSize(), messageSize = getHeaderSize(emulator) + length;
            Pointer header = control.share(written);
            header.setInt(0, messageSize);
            if (emulator.is64Bit()) {
                header.setInt(4, 0);
            }
            header.setInt(pointerSize, SocketIO.SOL_SOCKET);
            header.setInt(pointerSize + 4, type);
            written = Math.min(written + align(emulator, messageSize), size);
        }

        /**
         * @return how much of the control data there is now
         */
        int getWritten() {
            return written;
        }

        /**
         * @return whether the guest had too little space
         */
        boolean isTruncated() {
            return truncated;
        }
    }

}
