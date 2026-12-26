package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.StreamSocket;
import com.github.unidbg.unix.file.TcpChannel;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketOption;
import java.net.StandardSocketOptions;

public class TcpSocket extends InetSocketIO implements StreamSocket {

    private static final int BUFFER_SIZE = 0x20000;

    private final Emulator<?> emulator;
    private final DarwinTcpChannel channel;

    public TcpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    public TcpSocket(Emulator<?> emulator, short family) {
        this(emulator, family, new DarwinTcpChannel());
    }

    private TcpSocket(Emulator<?> emulator, short family, DarwinTcpChannel channel) {
        super(family, BUFFER_SIZE, BUFFER_SIZE);
        this.emulator = emulator;
        this.channel = channel;
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("Tcp opened '%s' from %s%n", this, emulator.getContext().getLRPointer());
        }
    }

    @Override
    public void close() {
        super.close();

        channel.close();
    }

    @Override
    protected int bind(InetSocketAddress address) throws IOException {
        return channel.bind(address);
    }

    @Override
    protected int connect(InetSocketAddress address) throws IOException {
        return channel.connect(address);
    }

    @Override
    public boolean isConnecting() {
        return channel.isConnecting();
    }

    @Override
    public boolean waitForConnection() {
        return channel.waitForConnection(getSendTimeout());
    }

    @Override
    public int getConnectResult() {
        return channel.getConnectResult();
    }

    @Override
    protected boolean isConnected() {
        return channel.isConnecting() || channel.isConnected(); // in this order, as it may connect in between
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
    public int getpeername(Pointer addr, Pointer addrlen) {
        return channel.isDisconnected() ? -UnixEmulator.EINVAL : super.getpeername(addr, addrlen);
    }

    @Override
    public int listen(int backlog) {
        return channel.listen(backlog);
    }

    @Override
    public boolean canAccept() {
        return channel.canAccept();
    }

    @Override
    public TcpSocket accept(Pointer addr, Pointer addrlen) {
        if (!channel.isListening()) {
            return null;
        }
        try {
            TcpChannel connection = channel.accept(isNonBlock(), 0); // SO_RCVTIMEO means nothing for it
            if (connection == null) {
                return null;
            }
            TcpSocket socket = new TcpSocket(emulator, family, (DarwinTcpChannel) connection);
            socket.inheritOptions(this);
            if (addr != null) {
                socket.getpeername(addr, addrlen);
            }
            return socket;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public boolean isListening() {
        return channel.isListening();
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        return channel.write(data, dontWait, getSendTimeout()); // the address means nothing for a connection
    }

    @Override
    public boolean canWrite() {
        return channel.canWrite();
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        int count = len == 0 && channel.isConnected() ? 0 : channel.receive(buf, len, peek, isNonBlock(), getReceiveTimeout());
        if (count >= 0 && addrlen != null) {
            addrlen.setInt(0, 0); // a connection does not tell where the data is from
        }
        return count;
    }

    /**
     * TCP has no control messages.
     */
    @Override
    protected int sendWithControl(byte[] data, byte[] control, boolean dontWait, Pointer dest_addr, int addrlen) {
        return -UnixEmulator.EINVAL;
    }

    @Override
    public boolean canRead() {
        return channel.canRead();
    }

    @Override
    protected boolean canRead(int count) {
        return channel.canRead(count);
    }

    @Override
    protected void waitForInput(int count) {
        channel.waitForInput(count, getReceiveTimeout());
    }

    @Override
    public int getPollEvents() {
        return channel.inOneLook(super::getPollEvents);
    }

    @Override
    protected boolean hasInput() {
        return channel.isListening() ? channel.hasConnection() : channel.available() > 0 || channel.hasError();
    }

    @Override
    protected int available() {
        return channel.available();
    }

    @Override
    public boolean hasInput(long lowWaterMark) {
        return canRead((int) Math.min(lowWaterMark, getReceiveBufferSize()));
    }

    @Override
    public long getInputSize() {
        if (channel.isListening()) {
            return channel.hasConnection() ? 1 : 0; // the host does not tell of more
        }
        return super.getInputSize();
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
        return channel.getTotalSpace();
    }

    @Override
    protected boolean hasSpace() {
        return channel.isConnected() && channel.hasSpace();
    }

    @Override
    protected boolean isInputEnded() {
        return channel.isInputEnded();
    }

    @Override
    protected boolean isOutputEnded() {
        return channel.isOutputEnded();
    }

    @Override
    protected void endInput() {
        channel.endInput();
    }

    @Override
    protected void endOutput() {
        channel.endOutput();
    }

    @Override
    protected int takeError() {
        return channel.takeError();
    }

    @Override
    protected <V> void setHostOption(SocketOption<V> option, V value) throws IOException {
        if (option != StandardSocketOptions.SO_BROADCAST) {
            channel.setOption(option, value);
        }
    }

    @Override
    public String toString() {
        return channel.toString();
    }

}
