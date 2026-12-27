package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.StreamSocket;
import com.github.unidbg.unix.file.TcpChannel;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;

public class TcpSocket extends InetSocketIO implements StreamSocket {

    private final Emulator<?> emulator;
    private final short family;
    private final TcpChannel channel;

    public TcpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    public TcpSocket(Emulator<?> emulator, short family) {
        this(emulator, family, new TcpChannel());
    }

    private TcpSocket(Emulator<?> emulator, short family, TcpChannel channel) {
        super(family, SOCK_STREAM, IPPROTO_TCP);
        this.emulator = emulator;
        this.family = family;
        this.channel = channel;
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("Tcp opened '%s' from %s%n", this, emulator.getContext().getLRPointer());
        }
    }

    private boolean isNonBlock() {
        return (oflags & IOConstants.O_NONBLOCK) != 0;
    }

    @Override
    public void close() {
        channel.close();
    }

    @Override
    protected int takeError() {
        return channel.takeError();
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
    public long getTotalSpace() {
        return channel.getTotalSpace();
    }

    @Override
    public boolean canWrite() {
        return channel.canWrite();
    }

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        return channel.write(data, dontWait, getSendTimeout());
    }

    @Override
    public boolean raisesSignal(int count) {
        return count == 0;
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT | MSG_EOR)) != 0) {
            return super.sendto(data, flags, dest_addr, addrlen);
        }
        return write(data, (flags & MSG_DONTWAIT) != 0); // the address means nothing for a connection
    }

    @Override
    public boolean canRead() {
        return channel.canRead();
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return channel.receive(buffer, count, false, isNonBlock(), getReceiveTimeout());
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if ((flags & ~(MSG_PEEK | MSG_NOSIGNAL)) != 0) {
            return super.recvfrom(backend, buf, len, flags, src_addr, addrlen);
        }
        if (addrlen != null) {
            addrlen.setInt(0, 0); // a connection does not tell where the data is from
        }
        return channel.receive(buf, len, (flags & MSG_PEEK) != 0, isNonBlock(), getReceiveTimeout());
    }

    @Override
    protected int available() {
        return channel.isListening() ? -UnixEmulator.EINVAL : channel.available();
    }

    @Override
    public int getPollEvents() {
        return channel.inOneLook(this::lookForEvents);
    }

    private int lookForEvents() {
        if (channel.isListening()) {
            return channel.hasConnection() ? POLLIN : 0;
        }
        if (channel.isConnecting()) {
            return 0;
        }
        int events = channel.isOutputEnded() || channel.hasSpace() ? POLLOUT : 0;
        if (channel.available() > 0) {
            events |= POLLIN;
        }
        if (channel.isInputEnded()) {
            events |= POLLIN | POLLRDHUP;
        }
        if (!channel.isConnected() || channel.isInputEnded() && channel.isOutputEnded()) {
            events |= POLLHUP;
        }
        return channel.hasError() ? events | POLLERR : events;
    }

    @Override
    public long getTotalInput() {
        return channel.getTotalInput();
    }

    @Override
    public boolean canAccept() {
        return channel.canAccept();
    }

    @Override
    protected boolean isListening() {
        return channel.isListening();
    }

    @Override
    public int listen(int backlog) {
        return channel.listen(backlog);
    }

    @Override
    public AndroidFileIO accept(Pointer addr, Pointer addrlen) {
        if (!channel.isListening()) { // also when another thread ended that while this one waited
            emulator.getMemory().setErrno(UnixEmulator.EINVAL);
            return null;
        }
        try {
            TcpChannel connection = channel.accept(isNonBlock(), getReceiveTimeout());
            if (connection == null) {
                emulator.getMemory().setErrno(UnixEmulator.EAGAIN);
                return null;
            }
            TcpSocket io = new TcpSocket(emulator, family, connection);
            io.inheritOptions(this);
            if (addr != null) {
                io.getpeername(addr, addrlen);
            }
            return io;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    protected int bind(InetSocketAddress address) throws IOException {
        return channel.bind(address);
    }

    @Override
    protected InetSocketAddress getRemoteSocketAddress() throws IOException {
        return channel.getRemoteAddress();
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() throws IOException {
        return channel.getLocalAddress();
    }

    @Override
    public int shutdown(int how) {
        return channel.shutdown(how);
    }

    @Override
    protected void setKeepAlive(int keepAlive) throws IOException {
        channel.setOption(StandardSocketOptions.SO_KEEPALIVE, keepAlive != 0);
    }

    @Override
    protected void setSendBufferSize(int size) throws IOException {
        channel.setOption(StandardSocketOptions.SO_SNDBUF, size);
    }

    @Override
    protected void setReceiveBufferSize(int size) throws IOException {
        channel.setOption(StandardSocketOptions.SO_RCVBUF, size);
    }

    @Override
    protected void setReuseAddress(int reuseAddress) throws IOException {
        channel.setOption(StandardSocketOptions.SO_REUSEADDR, reuseAddress != 0);
    }

    @Override
    protected void setLinger(int seconds) throws IOException {
        channel.setOption(StandardSocketOptions.SO_LINGER, seconds);
    }

    @Override
    protected void setTcpNoDelay(int tcpNoDelay) throws IOException {
        channel.setOption(StandardSocketOptions.TCP_NODELAY, tcpNoDelay != 0);
    }

    @Override
    public String toString() {
        return channel.toString();
    }
}
