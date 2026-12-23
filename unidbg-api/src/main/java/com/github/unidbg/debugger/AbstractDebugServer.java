package com.github.unidbg.debugger;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.AbstractARMDebugger;
import com.github.unidbg.utils.Inspector;
import keystone.Keystone;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.Queue;
import java.util.Scanner;
import java.util.concurrent.Semaphore;

public abstract class AbstractDebugServer extends AbstractARMDebugger implements DebugServer {

    private static final Logger log = LoggerFactory.getLogger(AbstractDebugServer.class);

    /**
     * Data for the client, written by the server thread. Debuggers send from the emulation thread too: every access
     * holds the lock of this queue, together with the switch of the socket to and from writing.
     */
    private final Queue<ByteBuffer> pendingWrites;

    /**
     * The TCP port the server listens on: the default of its client.
     */
    private final int port;

    public AbstractDebugServer(Emulator<?> emulator, int port) {
        super(emulator);
        this.port = port;

        pendingWrites = new ArrayDeque<>();
        input = ByteBuffer.allocate(PACKET_SIZE);

        setSingleStep(1); // break at attach
    }

    /**
     * Starts the server thread. Subclasses call it last in their constructors, once every field the thread reads is
     * set.
     */
    protected final void startServer() {
        Thread thread = new Thread(this, "dbgserver");
        thread.start();
    }

    private volatile Selector selector;
    private ServerSocketChannel serverSocketChannel;
    private volatile SocketChannel socketChannel;
    private final ByteBuffer input;

    private volatile boolean serverShutdown, closeConnection;
    private volatile boolean serverRunning;

    protected final boolean isServerRunning() {
        return serverRunning;
    }

    protected final boolean isDebuggerConnected() {
        return socketChannel != null;
    }

    @Override
    public final void run() {
        runServer();
    }

    private void runServer() {
        selector = null;
        serverSocketChannel = null;
        socketChannel = null;
        try {
            serverSocketChannel = ServerSocketChannel.open();
            serverSocketChannel.configureBlocking(false);

            serverSocketChannel.socket().bind(new InetSocketAddress(port));

            selector = Selector.open();
            serverSocketChannel.register(selector, SelectionKey.OP_ACCEPT);
        } catch(IOException ex) {
            throw new IllegalStateException(ex);
        }

        serverShutdown = false;
        serverRunning = true;

        System.err.println("Start " + this + " server on port: " + port);
        onServerStart();

        while(serverRunning) {
            try {
                int count = selector.select(50);
                if (count <= 0) {
                    if (!isDebuggerConnected() && System.in.available() > 0) {
                        String line = new Scanner(System.in).nextLine();
                        if ("c".equals(line)) {
                            serverRunning = false;
                            break;
                        } else {
                            System.out.println("c: continue");
                        }
                    }
                    continue;
                }

                Iterator<SelectionKey> selectedKeys = selector.selectedKeys().iterator();
                while (selectedKeys.hasNext()) {
                    SelectionKey key = selectedKeys.next();
                    selectedKeys.remove();
                    // Each handler can close the connection, which cancels the key for the next ones
                    if (key.isValid() && key.isAcceptable()) {
                        onSelectAccept(key);
                    }
                    if (key.isValid() && key.isReadable()) {
                        onSelectRead(key);
                    }
                    if (key.isValid() && key.isWritable()) {
                        onSelectWrite(key);
                    }
                }

                processInput(input);
            } catch(Throwable e) {
                log.warn("Debug server failed to serve the client", e);
            }
        }

        com.alibaba.fastjson.util.IOUtils.close(serverSocketChannel);
        serverSocketChannel = null;
        com.alibaba.fastjson.util.IOUtils.close(selector);
        selector = null;
        closeSocketChannel();
        resumeRun();
    }

    protected abstract void onServerStart();

    protected abstract void processInput(ByteBuffer input);

    private void enableNewConnections(boolean enable) {
        if (serverSocketChannel == null) {
            return;
        }
        SelectionKey key = serverSocketChannel.keyFor(selector);
        key.interestOps(enable ? SelectionKey.OP_ACCEPT : 0);
    }

    @SuppressWarnings("resource")
    private void onSelectAccept(SelectionKey key) throws IOException {
        ServerSocketChannel ssc = (ServerSocketChannel) key.channel();
        SocketChannel sc = ssc.accept();
        if (sc != null) {
            closeConnection = false;
            synchronized (pendingWrites) {
                pendingWrites.clear();
            }
            input.clear();
            sc.configureBlocking(false);
            sc.register(key.selector(), SelectionKey.OP_READ);
            socketChannel = sc;
            enableNewConnections(false);
            onDebuggerConnected();
        }
    }

    protected abstract void onDebuggerConnected();

    private void onSelectWrite(SelectionKey key) throws IOException {
        SocketChannel sc = (SocketChannel) key.channel();
        synchronized (pendingWrites) {
            if (pendingWrites.isEmpty() && closeConnection) {
                closeSocketChannel();
                return;
            }

            ByteBuffer bb;
            while ((bb = pendingWrites.peek()) != null) {
                try {
                    sc.write(bb);
                } catch (IOException ex) {
                    closeSocketChannel();
                    throw ex;
                }
                if (bb.remaining() > 0) {
                    break;
                }
                pendingWrites.remove();
            }

            if (pendingWrites.isEmpty() && !closeConnection) {
                enableWrites(false);
            }
        }
    }

    private void onSelectRead(SelectionKey key) {
        SocketChannel sc = (SocketChannel) key.channel();

        int numRead;
        try {
            numRead = sc.read(input);
        } catch(IOException ex) {
            numRead = -1;
        }

        if (numRead == -1) {
            closeSocketChannel();
        }
    }

    private void closeSocketChannel() {
        SocketChannel sc = socketChannel;
        if (sc == null) {
            return;
        }
        SelectionKey key = sc.keyFor(selector);
        if (key != null) key.cancel();
        IOUtils.close(sc);
        socketChannel = null;
        onDebuggerDisconnected();
        if (!serverShutdown) {
            enableNewConnections(true);
        } else {
            serverRunning = false;
        }
    }

    /**
     * The client went away, on its own or by a detach. Called on the server thread.
     */
    protected void onDebuggerDisconnected() {
    }

    /**
     * Switches the socket to writing or back to reading. Callers hold the lock of the pending writes: the switch
     * then always agrees with the queue, whichever thread adds to it.
     */
    private void enableWrites(boolean enable) {
        SocketChannel sc = socketChannel;
        Selector selector = this.selector;
        if (sc == null || selector == null) {
            return;
        }
        SelectionKey key = sc.keyFor(selector);
        if (key == null || !key.isValid()) { // The connection is closing
            return;
        }
        key.interestOps(enable ? SelectionKey.OP_WRITE : SelectionKey.OP_READ);
        if (enable) {
            selector.wakeup(); // A send from the emulation thread is written now, not after the select times out
        }
    }

    /**
     * Queues data for the client; safe on any thread.
     */
    protected final void sendData(byte[] data) {
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "sendData"));
        }
        ByteBuffer bb = ByteBuffer.wrap(data);
        synchronized (pendingWrites) {
            pendingWrites.add(bb);
            enableWrites(true);
        }
    }

    private Semaphore semaphore;

    /**
     * Waits until the client resumes: the server thread serves the client meanwhile and calls {@link #resumeRun()}.
     */
    @Override
    protected void loop(Emulator<?> emulator, long address, int size, DebugRunnable<?> runnable) throws Exception {
        if (address <= 0) {
            return;
        }

        semaphore = new Semaphore(0);

        onHitBreakPoint(emulator, address);
        semaphore.acquire();
    }

    @Override
    public <T> T run(DebugRunnable<T> runnable) {
        throw new UnsupportedOperationException();
    }

    protected abstract void onHitBreakPoint(Emulator<?> emulator, long address);

    public final void resumeRun() {
        if (semaphore != null) {
            semaphore.release();
        }
    }

    public final void singleStep() {
        setSingleStep(1);
        resumeRun();
    }

    @Override
    public final void close() {
        super.close();

        if (onDebuggerExit()) {
            shutdownServer();
        }
    }

    protected abstract boolean onDebuggerExit();

    public final void shutdownServer() {
        serverShutdown = true;
        closeConnection = true;
        synchronized (pendingWrites) {
            if (socketChannel == null) { // No client to close first: stop now, or the server thread keeps the JVM alive
                serverRunning = false;
            } else {
                enableWrites(true);
            }
        }
    }

    public final void detachServer() {
        closeConnection = true;
        synchronized (pendingWrites) {
            enableWrites(true);
        }
    }

    @Override
    protected Keystone createKeystone(boolean isThumb) {
        throw new UnsupportedOperationException();
    }

    @Override
    protected int resolveRegister(String command, String[] nameOut) {
        throw new UnsupportedOperationException();
    }

    @Override
    protected int resolveWriteRegister(String command) {
        throw new UnsupportedOperationException();
    }

    @Override
    protected void showWriteRegs(int reg) {
        throw new UnsupportedOperationException();
    }

    @Override
    protected void showWriteHelp() {
        throw new UnsupportedOperationException();
    }
}
