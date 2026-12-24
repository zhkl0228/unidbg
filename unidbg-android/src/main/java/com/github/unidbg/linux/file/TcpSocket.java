package com.github.unidbg.linux.file;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Arrays;

public class TcpSocket extends InetSocketIO implements FileIO {

    private static final Logger log = LoggerFactory.getLogger(TcpSocket.class);

    private final Socket socket;
    private ServerSocket serverSocket;

    private final Emulator<?> emulator;

    public TcpSocket(Emulator<?> emulator) {
        this(emulator, new Socket());
    }

    private TcpSocket(Emulator<?> emulator, Socket socket) {
        this.emulator = emulator;
        this.socket = socket;
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("Tcp opened '%s' from %s%n", this, emulator.getContext().getLRPointer());
        }
    }

    protected OutputStream outputStream;
    protected InputStream inputStream;

    @Override
    public void close() {
        IOUtils.close(outputStream);
        IOUtils.close(inputStream);
        IOUtils.close(socket);
        IOUtils.close(serverSocket);
        IOUtils.close(accepted);
    }

    @Override
    public int write(byte[] data) {
        try {
            if (log.isDebugEnabled()) {
                Inspector.inspect(data, "write hex=" + Hex.encodeHexString(data));
            }
            outputStream.write(data);
            return data.length;
        } catch (IOException e) {
            log.debug("write failed", e);
            emulator.getMemory().setErrno(UnixEmulator.EPIPE);
            return -1;
        }
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        boolean peek = (flags & MSG_PEEK) != 0;
        if (peek &&
                (flags & ~MSG_PEEK) == 0 &&
                inputStream.markSupported() &&
                src_addr == null && addrlen == null) {
            try {
                inputStream.mark(len);
                return readInternal(buf, len, false);
            } finally {
                try {
                    inputStream.reset();
                } catch (IOException e) {
                    log.warn("recvfrom", e);
                }
            }
        }

        return super.recvfrom(backend, buf, len, flags, src_addr, addrlen);
    }

    private byte[] receiveBuf;

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        int read = readInternal(buffer, count, true);
        if (read > 0) {
            totalRead += read;
        }
        return read;
    }

    protected int readInternal(Pointer buffer, int count, boolean logRead) {
        try {
            if (receiveBuf == null) {
                receiveBuf = new byte[socket.getReceiveBufferSize()];
            }
            int read = inputStream.read(receiveBuf, 0, Math.min(count, receiveBuf.length));
            if (read <= 0) {
                return 0; // the end of the stream is 0 for the guest
            }

            byte[] data = Arrays.copyOf(receiveBuf, read);
            buffer.write(0, data, 0, data.length);
            if (logRead && log.isDebugEnabled()) {
                Inspector.inspect(data, "readInternal socket=" + socket);
            }
            return data.length;
        } catch (IOException e) {
            log.debug("readInternal", e);
            emulator.getMemory().setErrno(UnixEmulator.ECONNRESET);
            return -1;
        }
    }

    @Override
    public int listen(int backlog) {
        try {
            SocketAddress address = socket.getLocalSocketAddress(); // a closed one gives the wildcard address
            serverSocket = new ServerSocket();
            com.alibaba.fastjson.util.IOUtils.close(socket);
            serverSocket.bind(address, backlog);
            return 0;
        } catch (IOException e) {
            log.debug("listen failed", e);
            emulator.getMemory().setErrno(UnixEmulator.EOPNOTSUPP);
            return -1;
        }
    }

    private Socket accepted;

    /**
     * Whether a read or an accept has something to give at once: data, the end of the stream or a connection.
     */
    @Override
    public boolean canRead() {
        try {
            if (serverSocket != null) {
                return hasConnection();
            }
            return inputStream == null || hasInput();
        } catch (IOException e) {
            log.debug("canRead", e);
            return true; // the call itself reports it
        }
    }

    @Override
    public int getPollEvents() {
        if (serverSocket != null) {
            return canRead() ? POLLIN : 0;
        }
        if (inputStream == null) { // not connected
            return POLLOUT | POLLHUP;
        }
        int events = super.getPollEvents();
        return inputEnded ? events | POLLRDHUP : events;
    }

    private long totalAccepted; // the connections of a listening socket
    private long totalRead;
    private boolean inputEnded;

    @Override
    public long getTotalInput() {
        try {
            if (serverSocket != null) {
                return totalAccepted;
            }
            return inputStream == null ? totalRead : totalRead + inputStream.available() + (inputEnded ? 1 : 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final int PROBE_MILLIS = 1; // Java only tells by trying, and 0 is no limit

    private boolean hasConnection() throws IOException {
        if (accepted != null) {
            return true;
        }
        serverSocket.setSoTimeout(PROBE_MILLIS);
        try {
            accepted = serverSocket.accept();
            totalAccepted++;
            return true;
        } catch (SocketTimeoutException e) {
            return false;
        } finally {
            serverSocket.setSoTimeout(0);
        }
    }

    protected boolean hasInput() throws IOException {
        if (inputStream.available() > 0) {
            return true;
        }
        socket.setSoTimeout(PROBE_MILLIS);
        try {
            inputStream.mark(1);
            if (inputStream.read() == -1) {
                inputEnded = true;
            } else {
                inputStream.reset();
            }
            return true;
        } catch (SocketTimeoutException e) {
            return false;
        } finally {
            socket.setSoTimeout(0);
        }
    }

    @Override
    public AndroidFileIO accept(Pointer addr, Pointer addrlen) {
        try {
            Socket socket = accepted == null ? serverSocket.accept() : accepted;
            accepted = null;
            TcpSocket io = new TcpSocket(emulator, socket);
            io.inputStream = new BufferedInputStream(socket.getInputStream());
            io.outputStream = socket.getOutputStream();
            if (addr != null) {
                io.getpeername(addr, addrlen);
            }
            return io;
        } catch (IOException e) {
            log.debug("accept failed", e);
            emulator.getMemory().setErrno(UnixEmulator.EAGAIN);
            return null;
        }
    }

    @Override
    protected int bind_ipv4(Pointer addr, int addrlen) {
        try {
            InetSocketAddress address = getAddress(addr, AF_INET);
            if (log.isDebugEnabled()) {
                byte[] data = addr.getByteArray(0, addrlen);
                Inspector.inspect(data, "address=" + address);
            }
            socket.bind(address);
            return 0;
        } catch (IOException e) {
            log.debug("bind ipv4 failed", e);
            emulator.getMemory().setErrno(UnixEmulator.EADDRINUSE);
            return -1;
        }
    }

    @Override
    protected int connect_ipv4(Pointer addr, int addrlen) {
        return connect(addr, addrlen, AF_INET);
    }

    @Override
    protected int connect_ipv6(Pointer addr, int addrlen) {
        return connect(addr, addrlen, AF_INET6);
    }

    private int connect(Pointer addr, int addrlen, int family) {
        if (log.isDebugEnabled()) {
            byte[] data = addr.getByteArray(0, addrlen);
            Inspector.inspect(data, "addr");
        }

        try {
            socket.connect(getAddress(addr, family));
            outputStream = socket.getOutputStream();
            inputStream = new BufferedInputStream(socket.getInputStream());
            return 0;
        } catch (IOException e) {
            log.debug("connect failed: family={}", family, e);
            emulator.getMemory().setErrno(UnixEmulator.ECONNREFUSED);
            return -1;
        }
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        InetSocketAddress remote = (InetSocketAddress) socket.getRemoteSocketAddress();
        fillAddress(remote, addr, addrlen);
        return 0;
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() {
        return (InetSocketAddress) (serverSocket == null ? socket.getLocalSocketAddress() : serverSocket.getLocalSocketAddress());
    }

    @Override
    protected void setKeepAlive(int keepAlive) throws SocketException {
        socket.setKeepAlive(keepAlive != 0);
    }

    @Override
    protected void setSendBufferSize(int size) throws SocketException {
        socket.setSendBufferSize(size);

    }

    @Override
    protected void setReceiveBufferSize(int size) throws SocketException {
        socket.setReceiveBufferSize(size);
    }

    @Override
    protected void setReuseAddress(int reuseAddress) throws SocketException {
        socket.setReuseAddress(reuseAddress != 0);
    }

    @Override
    protected void setTcpNoDelay(int tcpNoDelay) throws SocketException {
        socket.setTcpNoDelay(tcpNoDelay != 0);
    }

    @Override
    protected int getTcpNoDelay() throws SocketException {
        return socket.getTcpNoDelay() ? 1 : 0;
    }

    @Override
    public int shutdown(int how) {
        try {
            switch (how) {
                case SHUT_RD:
                    shutdownInput();
                    return 0;
                case SHUT_WR:
                    shutdownOutput();
                    return 0;
                case SHUT_RDWR:
                    com.alibaba.fastjson.util.IOUtils.close(outputStream);
                    IOUtils.close(inputStream);
                    outputStream = null;
                    inputStream = null;
                    return 0;
            }
        } catch (IOException e) {
            log.debug("shutdown failed: how={}", how, e);
            emulator.getMemory().setErrno(UnixEmulator.ENOTCONN);
            return -1;
        }

        return super.shutdown(how);
    }

    protected void shutdownInput() throws IOException {
        socket.shutdownInput();
    }

    protected void shutdownOutput() throws IOException {
        socket.shutdownOutput();
    }

    @Override
    public String toString() {
        return socket.toString();
    }
}
