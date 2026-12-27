package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.UdpChannel;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketOption;
import java.net.StandardSocketOptions;

public class UdpSocket extends InetSocketIO {

    private static final int MAX_DATAGRAM_SIZE = 9216; // also the default of SO_SNDBUF
    private static final int RECEIVE_BUFFER_SIZE = 786896;
    private static final int ADDRESS_SIZE = 16; // which is in front of each datagram in the queue

    private final UdpChannel channel;
    private boolean inputEnded, outputEnded;

    public UdpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    /**
     * @throws UnsupportedOperationException for AF_INET6 when the host has no IPv6
     */
    public UdpSocket(Emulator<?> emulator, short family) {
        this(emulator, family, new UdpChannel(family == AF_INET6));
    }

    private UdpSocket(Emulator<?> emulator, short family, UdpChannel channel) {
        super(emulator, family, channel, MAX_DATAGRAM_SIZE, RECEIVE_BUFFER_SIZE);
        this.channel = channel;
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("Udp opened '%s' from %s%n", this, emulator.getContext().getLRPointer());
        }
    }

    @Override
    public void close() {
        super.close();

        channel.close();
    }

    @Override
    public boolean hasMessages() {
        return true;
    }

    @Override
    protected int bind(InetSocketAddress address) throws IOException {
        return channel.bind(address);
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        if (getFamily(addr) == AF_UNSPEC) {
            try {
                channel.disconnect();
                return -UnixEmulator.EAFNOSUPPORT; // all the same
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return super.connect(addr, addrlen);
    }

    @Override
    protected int connect(InetSocketAddress address) throws IOException {
        return channel.connect(address);
    }

    @Override
    protected boolean isConnected() {
        return channel.isConnected();
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() throws IOException {
        return channel.getLocalAddress();
    }

    @Override
    protected InetSocketAddress getRemoteSocketAddress() throws IOException {
        return channel.getRemoteAddress();
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        if (data.length > MAX_DATAGRAM_SIZE) {
            return -UnixEmulator.EMSGSIZE;
        }
        if (dest_addr == null) {
            return channel.write(data);
        }
        return channel.isConnected() ? -UnixEmulator.EISCONN : callWithAddress(dest_addr, addrlen, address -> channel.send(data, address));
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        if (inputEnded) {
            return 0;
        }
        UdpChannel.Datagram datagram = channel.receive(peek, isNonBlock(), getReceiveTimeout());
        if (datagram.getError() != 0) {
            return datagram.getError();
        }
        if (src_addr != null) {
            writeAddress(datagram.getSource(), src_addr, addrlen);
        }
        datagram.copyTo(buf, len);
        return datagram.length();
    }

    @Override
    protected boolean refusesUrgentData() {
        return true;
    }

    @Override
    public boolean canRead() {
        return inputEnded || isClosed() || channel.canRead();
    }

    @Override
    protected boolean hasInput() {
        return channel.canRead();
    }

    @Override
    protected int available() {
        int size = channel.available();
        return size == -1 ? 0 : ADDRESS_SIZE + size;
    }

    @Override
    protected int getNextSize() {
        return Math.max(channel.available(), 0);
    }

    @Override
    public int getPendingError() {
        return channel.getError();
    }

    @Override
    public long getTotalInput() {
        return channel.getTotalInput();
    }

    @Override
    public long getTotalSpace() {
        return 0; // there always is some
    }

    @Override
    protected boolean hasSpace() {
        return true;
    }

    @Override
    protected boolean isInputEnded() {
        return inputEnded;
    }

    @Override
    protected boolean isOutputEnded() {
        return outputEnded;
    }

    @Override
    protected void endInput() {
        inputEnded = true;
    }

    @Override
    protected void endOutput() {
        outputEnded = true;
    }

    @Override
    protected int takeError() {
        return channel.takeError();
    }

    @Override
    protected <V> void setHostOption(SocketOption<V> option, V value) throws IOException {
        if (option == StandardSocketOptions.SO_REUSEADDR || option == StandardSocketOptions.SO_BROADCAST ||
                option == StandardSocketOptions.SO_SNDBUF || option == StandardSocketOptions.SO_RCVBUF) {
            channel.setOption(option, value);
        }
    }

    @Override
    public String toString() {
        return channel.toString();
    }

}
