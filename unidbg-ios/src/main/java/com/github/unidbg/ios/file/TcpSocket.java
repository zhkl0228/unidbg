package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.DarwinErrno;
import com.github.unidbg.ios.DarwinInterface;
import com.github.unidbg.ios.DarwinSyscallHandler;
import com.github.unidbg.ios.struct.kernel.ConnectionInfoRequest;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.StreamSocket;
import com.github.unidbg.unix.file.TcpChannel;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketOption;
import java.net.StandardSocketOptions;

public class TcpSocket extends InetSocketIO implements StreamSocket {

    private static final int BUFFER_SIZE = 0x20000;

    private final DarwinTcpChannel channel;

    public TcpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    public TcpSocket(Emulator<?> emulator, short family) {
        this(emulator, family, new DarwinTcpChannel());
    }

    private TcpSocket(Emulator<?> emulator, short family, DarwinTcpChannel channel) {
        super(emulator, family, null, BUFFER_SIZE, BUFFER_SIZE);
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

    private boolean boundByConnect; // not by a bind, nor by the listener that accepted it

    @Override
    protected int connect(InetSocketAddress address) throws IOException {
        boundByConnect |= channel.getLocalAddress().getPort() == 0;
        return channel.connect(address);
    }

    @Override
    public boolean isConnecting() {
        return channel.isConnecting();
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
    public int getConnectionState() {
        return channel.isConnected() ? SOCKEV_CONNECTED : channel.isDisconnected() ? SOCKEV_DISCONNECTED : 0;
    }

    @Override
    public int getAcceptedPort() {
        return channel.getAcceptedPort();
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

    private static final int SIOCGCONNINFO64 = 0xc0407398;

    private static final int CIF_CONNECTING = 0x1; /* connection is being connected */
    private static final int CIF_CONNECTED = 0x2; /* connection is connected */
    private static final int CIF_DISCONNECTED = 0x8; /* connection is disconnected */
    private static final int CIF_BOUND = 0x20 | 0x40; /* bound to an address and to a port */
    private static final int CIF_PREFERRED = 0x80; /* connection is preferred */

    private static final int CIAUX_TCP = 0x1; /* TCP auxiliary data */
    private static final int TCP_INFO_SIZE = 212;

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if ((int) request == SIOCGCONNINFO64) {
            ConnectionInfoRequest info = new ConnectionInfoRequest(UnidbgPointer.pointer(emulator, argp));
            info.unpack();
            try {
                fillConnectionInfo(info);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            info.pack();
            return 0;
        }
        return super.ioctl(emulator, request, argp);
    }

    /**
     * What copyconninfo gives, which calls twice: first without room, for the sizes. The statistics of TCP are all 0 on an iPhone 5s
     * with iOS 7.1.2 as well.
     */
    private void fillConnectionInfo(ConnectionInfoRequest info) throws IOException {
        InetSocketAddress remote = getRemoteSocketAddress();
        int state = getConnectionState();
        info.flags = state == SOCKEV_CONNECTED ? CIF_CONNECTED | CIF_PREFERRED : state == SOCKEV_DISCONNECTED ? CIF_DISCONNECTED : channel.isConnecting() ? CIF_CONNECTING : 0;
        if (!boundByConnect) {
            info.flags |= CIF_BOUND;
        }
        DarwinInterface networkInterface = remote == null ? null : getInterface(getLocalSocketAddress().getAddress());
        info.ifindex = networkInterface == null ? 0 : networkInterface.getIndex();
        info.error = DarwinErrno.fromLinux(channel.getError());
        info.src_len = copyOut(toSockaddr(getLocalSocketAddress()), info.src, info.src_len);
        info.dst_len = copyOut(toSockaddr(remote == null ? new InetSocketAddress(0) : remote), info.dst, info.dst_len);
        info.aux_type = CIAUX_TCP;
        info.aux_len = copyOut(new byte[TCP_INFO_SIZE], info.aux_data, info.aux_len);
    }

    /**
     * @return null when no interface has the address
     */
    private DarwinInterface getInterface(InetAddress local) {
        for (DarwinInterface networkInterface : getNetworkInterfaces(emulator)) {
            if (networkInterface.hasAddress(local)) {
                return networkInterface;
            }
        }
        return null;
    }

    private static final int TCP_CONNECTION_INFO = 0x106; // since iOS 9, but an app can ask while the libraries are those of 7.1
    private static final int TCP_INFO = 0x200;

    private final TcpStatistics statistics = new TcpStatistics();

    @Override
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        if (level != IPPROTO_TCP || optname != TCP_INFO && optname != TCP_CONNECTION_INFO) {
            return super.getsockopt(level, optname, optval, optlen);
        }
        try {
            int state = getState();
            InetSocketAddress local = getLocalSocketAddress();
            DarwinInterface networkInterface = state > TcpStatistics.STATE_LISTEN ? getInterface(local.getAddress()) : null;
            return writeOption(optname == TCP_CONNECTION_INFO ? statistics.toConnectionInfo(state, networkInterface, getReceiveBufferSize()) :
                    statistics.toStruct(state, networkInterface, local, getRemoteSocketAddress(), getReceiveBufferSize(), DarwinSyscallHandler.getKernelVersion(emulator)), optval, optlen);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @return the state of the protocol
     */
    private int getState() {
        if (channel.isListening()) {
            return TcpStatistics.STATE_LISTEN;
        }
        if (channel.isConnecting()) {
            return TcpStatistics.STATE_SYN_SENT;
        }
        if (!channel.isConnected()) {
            return TcpStatistics.STATE_CLOSED;
        }
        return channel.isEndedByPeer() ? TcpStatistics.STATE_CLOSE_WAIT : channel.isOutputEnded() ? TcpStatistics.STATE_FIN_WAIT_2 : TcpStatistics.STATE_ESTABLISHED;
    }

    /**
     * @return the size that the whole data has
     */
    private int copyOut(byte[] data, long address, int size) {
        Pointer buffer = UnidbgPointer.pointer(emulator, address);
        if (buffer != null) {
            buffer.write(0, data, 0, Math.min(size, data.length));
        }
        return data.length;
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
        int count = channel.write(data, dontWait, getSendTimeout()); // the address means nothing for a connection
        if (count > 0) {
            statistics.onSent(count);
        }
        return count;
    }

    @Override
    public boolean canWrite() {
        return channel.canWrite();
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        int count = len == 0 && channel.isConnected() ? 0 : channel.receive(buf, len, peek, isNonBlock(), getReceiveTimeout());
        if (count > 0 && !peek) {
            statistics.onReceived(count);
        }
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
