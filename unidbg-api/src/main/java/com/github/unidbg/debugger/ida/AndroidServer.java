package com.github.unidbg.debugger.ida;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.debugger.AbstractDebugServer;
import com.github.unidbg.debugger.DebugRunnable;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.memory.SvcMemory;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * The remote debugger server of IDA for ARM Linux and Android ("Remote ARM Linux/Android debugger"), as the protocol
 * of the IDA SDK has it since IDA 9.1: the server of the SDK (dbg_rpc_handler.cpp) and sessions of IDA 9.5 with
 * its own server are the samples.
 * <p>
 * Packets are the length of the data (big endian), the code, then the data. The server opens with RPC_OPEN; the
 * client sends requests, each answered with RPC_OK and its data, or RPC_UNK when not understood. Requests about the
 * process state are served on the emulation thread while it is stopped; a stop the client did not ask for is one the
 * server makes to serve them. Events reach the client as the reply to RPC_GET_DEBUG_EVENT, or as RPC_EVENT once the
 * client polls for them.
 */
public class AndroidServer extends AbstractDebugServer {

    private static final Logger log = LoggerFactory.getLogger(AndroidServer.class);

    /**
     * The protocol version (IDD_INTERFACE_VERSION) of IDA 9.1 to 9.4: the same packets as of IDA 9.5.
     */
    public static final int IDA_PROTOCOL_VERSION_V9_1 = 31;

    /**
     * The protocol version (IDD_INTERFACE_VERSION) of IDA 9.5.
     */
    public static final int IDA_PROTOCOL_VERSION_V9_5 = 32;

    /**
     * The port of the debugger servers of IDA, android_server and armlinux_server included.
     */
    public static final int DEFAULT_PORT = 23946;

    private static final int DEBUGGER_ID_ARM_LINUX_USER = 11;

    private static final int RPC_OK = 0;
    private static final int RPC_UNK = 1;
    private static final int RPC_OPEN = 3;
    private static final int RPC_EVENT = 4;
    private static final int RPC_EVOK = 5;
    private static final int RPC_INIT = 10;
    private static final int RPC_TERM = 11;
    private static final int RPC_GET_PROCESSES = 12;
    private static final int RPC_EXIT_PROCESS = 14;
    private static final int RPC_ATTACH_PROCESS = 15;
    private static final int RPC_DETACH_PROCESS = 16;
    private static final int RPC_GET_DEBUG_EVENT = 17;
    private static final int RPC_PREPARE_TO_PAUSE_PROCESS = 18;
    private static final int RPC_STOPPED_AT_DEBUG_EVENT = 19;
    private static final int RPC_CONTINUE_AFTER_EVENT = 20;
    private static final int RPC_SET_RESUME_MODE = 23;
    private static final int RPC_GET_MEMORY_INFO = 24;
    private static final int RPC_READ_MEMORY = 25;
    private static final int RPC_WRITE_MEMORY = 26;
    private static final int RPC_UPDATE_BPTS = 27;
    private static final int RPC_READ_REGS = 31;
    private static final int RPC_WRITE_REG = 32;
    private static final int RPC_SET_EXCEPTION_INFO = 34;
    private static final int RPC_GET_DYNREGS = 48;

    private static final int DRC_OK = 1;
    private static final int DRC_FAILED = -1;
    private static final int DRC_IDBSEG = -4;
    private static final int DRC_NOCHG = -6;

    private static final int GDE_NO_EVENT = 0;
    private static final int GDE_ONE_EVENT = 1;
    private static final int GDE_MANY_EVENTS = 2;

    private static final int RESMOD_INTO = 1;

    private static final int BPT_SOFT = 4;
    private static final int BPT_OK = 0;
    private static final int BPT_BAD_TYPE = 2;
    private static final int BPT_READ_ERROR = 7;
    private static final int BPT_WRITE_ERROR = 8;

    private static final int SEGPERM_EXEC = 1;
    private static final int SEGPERM_WRITE = 2;
    private static final int SEGPERM_READ = 4;

    private static final long DBG_HAS_GET_PROCESSES = 0x100000000L;
    private static final long DBG_HAS_DETACH_PROCESS = 0x400000000L;

    /**
     * The exit code the Linux server reports for a process it killed: SIGKILL.
     */
    private static final int KILLED_EXIT_CODE = 9;

    private final int protocolVersion;
    private final RegisterSet registerSet;
    private final int pid;

    /**
     * A request about the process, served on the emulation thread.
     */
    private static final class Request {
        final int code;
        final byte[] data;
        Request(int code, byte[] data) {
            this.code = code;
            this.data = data;
        }
    }

    /**
     * Not a code of the protocol: the client went away, and its breakpoints go.
     */
    private static final int REQUEST_CLIENT_GONE = -1;

    private final BlockingQueue<Request> targetRequests = new LinkedBlockingQueue<>();

    /**
     * Guards the stop requests against the emulation thread stopping and resuming.
     */
    private final Object state = new Object();
    private boolean stopped;
    private boolean pauseRequested;
    private boolean serviceRequested;
    private volatile boolean attachRequested;

    /**
     * Events for the client; the lock also orders their sending with the replies to RPC_GET_DEBUG_EVENT.
     */
    private final Deque<DebugEvent> events = new ArrayDeque<>();
    private boolean pollingEvents;

    /**
     * Breakpoints the client set, by address without the Thumb bit, and whether the server added them: the harness's
     * own ones at the same addresses stay when the client deletes its own.
     */
    private final Map<Long, Boolean> clientBreakPoints = Collections.synchronizedMap(new HashMap<>());

    // State of the server thread
    private ByteBuffer pendingInput = ByteBuffer.allocate(0);
    private boolean awaitingOpenReply;
    private boolean terminated;

    /**
     * A client attached, and was told of the attach: the stops are its events.
     */
    private volatile boolean sessionAttached;

    // State of the emulation thread
    private boolean stepRequested;
    private boolean stepping;
    private boolean killed;
    private byte[] lastMemoryInfo;

    public AndroidServer(Emulator<?> emulator, int protocolVersion) {
        super(emulator, DEFAULT_PORT);
        this.protocolVersion = protocolVersion;
        this.registerSet = new RegisterSet(emulator);
        this.pid = emulator.getPid();
        startServer();
    }

    @Override
    protected void onServerStart() {
    }

    @Override
    protected void onDebuggerConnected() {
        pendingInput = ByteBuffer.allocate(0);
        terminated = false;
        awaitingOpenReply = true;
        sendPacket(RPC_OPEN, new PacketWriter().dd(protocolVersion).dd(DEBUGGER_ID_ARM_LINUX_USER).dd(emulator.getPointerSize()).toByteArray());
    }

    @Override
    protected void onDebuggerDisconnected() {
        attachRequested = false;
        sessionAttached = false;
        clearEvents();
        if (!clientBreakPoints.isEmpty()) { // Taken away on the emulation thread, which stops for it if running
            queueTargetRequest(new Request(REQUEST_CLIENT_GONE, new byte[0]));
        }
    }

    private void clearEvents() {
        synchronized (events) {
            events.clear();
            pollingEvents = false;
        }
    }

    /**
     * Queues a request for the emulation thread, and stops the emulation to serve it unless stopped.
     */
    private void queueTargetRequest(Request request) {
        synchronized (state) {
            targetRequests.add(request);
            if (!stopped) {
                serviceRequested = true;
                setSingleStep(1);
            }
        }
    }

    /**
     * Packets of the client: the length of the data (big endian), the code, then the data.
     */
    @Override
    protected void processInput(ByteBuffer input) {
        input.flip();
        if (!input.hasRemaining()) {
            input.clear();
            return;
        }
        ByteBuffer buffer = ByteBuffer.allocate(pendingInput.remaining() + input.remaining());
        buffer.put(pendingInput).put(input).flip();
        input.clear();

        while (buffer.remaining() >= 5 && buffer.remaining() - 5 >= buffer.getInt(buffer.position())) {
            int length = buffer.getInt();
            int code = buffer.get() & 0xff;
            byte[] data = new byte[length];
            buffer.get(data);
            onPacket(code, data);
        }
        pendingInput = buffer.slice();
    }

    private void onPacket(int code, byte[] data) {
        if (log.isDebugEnabled()) {
            log.debug("<- code={} data={}", code, Hex.encodeHexString(data));
        }
        try {
            switch (code) {
                case RPC_OK:
                    onClientReply(new PacketReader(data));
                    break;
                case RPC_EVOK:
                    new PacketReader(data).finish();
                    break;
                case RPC_INIT:
                    init(new PacketReader(data));
                    break;
                case RPC_GET_DYNREGS:
                    new PacketReader(data).finish();
                    sendReply(new PacketWriter().dd(DRC_OK).bytes(registerSet.serialized()));
                    break;
                case RPC_SET_EXCEPTION_INFO:
                    setExceptionInfo(new PacketReader(data));
                    break;
                case RPC_GET_PROCESSES:
                    new PacketReader(data).finish();
                    String name = "[" + emulator.getPointerSize() * 8 + "] " + emulator.getProcessName();
                    sendReply(new PacketWriter().dd(DRC_OK).dd(1).dd(pid).str(name));
                    break;
                case RPC_ATTACH_PROCESS:
                    attach(new PacketReader(data));
                    break;
                case RPC_GET_DEBUG_EVENT:
                    getDebugEvent(new PacketReader(data));
                    break;
                case RPC_PREPARE_TO_PAUSE_PROCESS:
                    new PacketReader(data).finish();
                    synchronized (state) {
                        pauseRequested = true;
                        requestStop();
                    }
                    sendReply(new PacketWriter().dd(DRC_OK));
                    break;
                case RPC_TERM:
                    new PacketReader(data).finish();
                    terminated = true;
                    sendReply(new PacketWriter());
                    break;
                case RPC_EXIT_PROCESS:
                case RPC_DETACH_PROCESS:
                case RPC_STOPPED_AT_DEBUG_EVENT:
                case RPC_CONTINUE_AFTER_EVENT:
                case RPC_SET_RESUME_MODE:
                case RPC_GET_MEMORY_INFO:
                case RPC_READ_MEMORY:
                case RPC_WRITE_MEMORY:
                case RPC_UPDATE_BPTS:
                case RPC_READ_REGS:
                case RPC_WRITE_REG:
                    queueTargetRequest(new Request(code, data));
                    break;
                default:
                    log.warn("Unknown request of the client: code={}, data={}", code, Hex.encodeHexString(data));
                    sendPacket(RPC_UNK, new byte[0]);
                    break;
            }
        } catch (RuntimeException e) {
            onRequestFailed(code, data, e);
        }
    }

    /**
     * Answers a request that failed with RPC_UNK, the answer the client fails the request on.
     */
    private void onRequestFailed(int code, byte[] data, RuntimeException e) {
        log.warn("Failed to serve the packet of the client: code={}, data={}", code, Hex.encodeHexString(data), e);
        if (code != RPC_OK && code != RPC_EVOK) {
            sendPacket(RPC_UNK, new byte[0]);
        }
    }

    /**
     * RPC_OK from the client: its answer to RPC_OPEN, or the end of the session after RPC_TERM.
     */
    private void onClientReply(PacketReader reader) {
        if (awaitingOpenReply) {
            awaitingOpenReply = false;
            if (reader.dd() == 0) { // The client closes the connection, and tells its user why
                reader.finish();
                log.warn("The IDA client refused the protocol version {}: protocol {} is IDA 9.1 to 9.4, protocol {} IDA 9.5",
                        protocolVersion, IDA_PROTOCOL_VERSION_V9_1, IDA_PROTOCOL_VERSION_V9_5);
                return;
            }
            reader.skipStr(); // The password: none is asked
            reader.finish();
            sendReply(new PacketWriter().dd(1));
        } else if (terminated) {
            reader.finish();
            detachServer();
        } else {
            throw new IllegalStateException("RPC_OK while no request of the server is pending");
        }
    }

    private void init(PacketReader reader) {
        reader.dq(); // debugger_flags
        reader.dd(); // debug_debugger
        reader.skipStr(); // debugger_name
        reader.skipStr(); // debugger_processor
        reader.dd(); // debugger_id
        reader.finish();
        sendReply(new PacketWriter().dd(DRC_OK).dq(DBG_HAS_GET_PROCESSES | DBG_HAS_DETACH_PROCESS).bytes(registerSet.serialized()));
    }

    private void setExceptionInfo(PacketReader reader) {
        long qty = reader.dd();
        for (long i = 0; i < qty; i++) {
            reader.dd(); // code
            reader.dd(); // flags
            reader.skipStr(); // name
            reader.skipStr(); // description
        }
        reader.finish();
        sendReply(new PacketWriter());
    }

    /**
     * Attaches to the emulator: the process is the one it lists. The events of the attach come at the next stop.
     */
    private void attach(PacketReader reader) {
        reader.dd(); // pid
        reader.sdd(); // event_id
        reader.dd(); // flags
        reader.finish();
        clearEvents(); // Any left are of a session before
        sendReply(new PacketWriter().dd(DRC_OK).dd(emulator.getPointerSize()).str("linux").bytes(registerSet.serialized()));
        synchronized (state) {
            attachRequested = true;
            requestStop();
        }
    }

    /**
     * Gives the next event, waiting for it the time the client allows; with none, the next one goes to the client
     * as RPC_EVENT.
     */
    private void getDebugEvent(PacketReader reader) {
        long timeout = reader.dd();
        reader.finish();
        synchronized (events) {
            pollingEvents = false; // Asked for now: an event meanwhile is the reply
            long deadline = System.currentTimeMillis() + timeout;
            long remaining = timeout;
            while (events.isEmpty() && remaining > 0) {
                try {
                    events.wait(remaining);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                remaining = deadline - System.currentTimeMillis();
            }
            DebugEvent event = events.poll();
            if (event == null) {
                pollingEvents = true;
                sendReply(new PacketWriter().dd(GDE_NO_EVENT));
            } else {
                sendReply(new PacketWriter().dd(events.isEmpty() ? GDE_ONE_EVENT : GDE_MANY_EVENTS).bytes(event.pack()));
            }
        }
    }

    private void addEvent(DebugEvent event) {
        if (log.isDebugEnabled()) {
            log.debug("addEvent {}", event);
        }
        synchronized (events) {
            if (pollingEvents) {
                pollingEvents = false;
                sendPacket(RPC_EVENT, event.pack());
            } else {
                events.add(event);
                events.notifyAll();
            }
        }
    }

    /**
     * Stops the emulation at the next instruction, unless stopped. Callers hold the lock of the state.
     */
    private void requestStop() {
        if (!stopped) {
            setSingleStep(1);
        }
    }

    /**
     * Resumes the emulation unless a request waits, which the caller serves first. The single step of a stop asked
     * meanwhile stays.
     */
    private boolean tryResume() {
        synchronized (state) {
            if (!targetRequests.isEmpty()) {
                return false;
            }
            stopped = false;
            setSingleStep(stepping || pauseRequested || attachRequested ? 1 : 0);
            return true;
        }
    }

    /**
     * Serves the client while stopped, until it resumes the emulation or the server stops.
     */
    @Override
    protected final void loop(Emulator<?> emulator, long address, int size, DebugRunnable<?> runnable) throws Exception {
        if (address <= 0) {
            return;
        }
        boolean pause, service;
        synchronized (state) {
            stopped = true;
            pause = pauseRequested;
            service = serviceRequested;
            pauseRequested = false;
            serviceRequested = false;
        }
        boolean step = stepping;
        stepping = false;

        boolean resume = false;
        if (sessionAttached && !attachRequested) {
            if (step) {
                addEvent(DebugEvent.step(pid, address));
            } else if (clientBreakPoints.containsKey(address & ~1L)) {
                addEvent(DebugEvent.breakpoint(pid, address));
            } else if (pause || !service) { // Asked by the client, or made by the harness
                addEvent(DebugEvent.suspended(pid, address));
            } else { // A stop to serve requests
                resume = true;
            }
        } else if (!attachRequested && service) { // A stop to serve requests without a client attached
            resume = true;
        }

        while (true) {
            if (attachRequested) {
                attachRequested = false;
                reportAttach(address);
                resume = false;
            }
            if (resume && tryResume()) {
                return;
            }
            Request request = targetRequests.poll(50, TimeUnit.MILLISECONDS);
            if (request == null) {
                if (!isServerRunning()) { // Runs on without a client
                    synchronized (state) {
                        stopped = false;
                    }
                    return;
                }
                if (killed && !isDebuggerConnected()) {
                    log.info("The IDA client killed the process");
                    System.exit(KILLED_EXIT_CODE);
                }
                continue;
            }
            if (serveTargetRequest(request)) {
                resume = true;
            }
        }
    }

    /**
     * The events of an attach: the loaded modules, then the process start and attach at the address.
     */
    private void reportAttach(long address) {
        sessionAttached = true;
        lastMemoryInfo = null;
        List<Module> modules = new ArrayList<>(emulator.getMemory().getLoadedModules());
        modules.sort(Comparator.comparingLong(m -> m.base));
        for (Module module : modules) {
            addEvent(DebugEvent.module(DebugEvent.LIB_LOADED, pid, module.base, module.getPath(), module.base, module.size));
        }
        // No executable of the process is mapped: the Linux server then reports none
        String name = emulator.getProcessName();
        addEvent(DebugEvent.module(DebugEvent.PROCESS_STARTED, pid, address, name, DebugEvent.BADADDR, 0));
        addEvent(DebugEvent.module(DebugEvent.PROCESS_ATTACHED, pid, address, name, DebugEvent.BADADDR, 0));
    }

    /**
     * Serves a request about the process, on the emulation thread; returns whether the client resumed it.
     */
    private boolean serveTargetRequest(Request request) {
        try {
            PacketReader reader = new PacketReader(request.data);
            switch (request.code) {
                case REQUEST_CLIENT_GONE:
                    reader.finish();
                    removeClientBreakPoints();
                    return false;
                case RPC_READ_REGS:
                    readRegisters(reader);
                    return false;
                case RPC_WRITE_REG:
                    writeRegister(reader);
                    return false;
                case RPC_READ_MEMORY:
                    readMemory(reader);
                    return false;
                case RPC_WRITE_MEMORY:
                    writeMemory(reader);
                    return false;
                case RPC_GET_MEMORY_INFO:
                    reader.finish();
                    getMemoryInfo();
                    return false;
                case RPC_UPDATE_BPTS:
                    updateBreakPoints(reader);
                    return false;
                case RPC_SET_RESUME_MODE: {
                    reader.dd(); // tid
                    int mode = reader.sdd();
                    reader.finish();
                    if (mode != RESMOD_INTO) {
                        throw new IllegalArgumentException("Unknown resume mode " + mode);
                    }
                    stepRequested = true;
                    sendReply(new PacketWriter().dd(DRC_OK));
                    return false;
                }
                case RPC_STOPPED_AT_DEBUG_EVENT: {
                    reader.db(); // dlls_added: no names are imported
                    int askThreadNames = reader.db();
                    reader.finish();
                    if (askThreadNames != 1) {
                        throw new IllegalArgumentException("ask_thr_names=" + askThreadNames);
                    }
                    sendReply(new PacketWriter().dd(0)); // No thread has a name
                    return false;
                }
                case RPC_CONTINUE_AFTER_EVENT:
                    return continueAfterEvent(reader);
                case RPC_DETACH_PROCESS:
                    reader.finish();
                    removeClientBreakPoints();
                    sessionAttached = false;
                    stepRequested = false;
                    addEvent(DebugEvent.detached(pid));
                    sendReply(new PacketWriter().dd(DRC_OK));
                    return false;
                case RPC_EXIT_PROCESS:
                    reader.finish();
                    removeClientBreakPoints();
                    killed = true;
                    addEvent(DebugEvent.exited(pid, KILLED_EXIT_CODE));
                    sendReply(new PacketWriter().dd(DRC_OK));
                    return false;
                default:
                    throw new IllegalStateException("Not a request about the process: " + request.code);
            }
        } catch (RuntimeException e) {
            onRequestFailed(request.code, request.data, e);
            return false;
        }
    }

    /**
     * The client goes on after an event; the emulation resumes once no event waits. The event is not always the last
     * one given: after a pause the client makes to set breakpoints, it sends back the stop before.
     */
    private boolean continueAfterEvent(PacketReader reader) {
        DebugEvent.read(reader);
        boolean more;
        synchronized (events) {
            more = !events.isEmpty();
        }
        sendReply(new PacketWriter().dd(DRC_OK));
        if (more || killed) { // A killed process waits for the end of the session
            return false;
        }
        if (stepRequested) {
            stepRequested = false;
            stepping = true;
        }
        return true;
    }

    private void readRegisters(PacketReader reader) {
        reader.dd(); // tid
        reader.dd(); // clsmask: the map has the registers of the classes
        int nregs = (int) reader.dd();
        byte[] map = reader.bytes((nregs + 7) / 8);
        reader.finish();
        List<RegisterSet.Register> registers = registerSet.registers;
        if (nregs != registers.size()) {
            throw new IllegalArgumentException("The client has " + nregs + " registers, the server " + registers.size());
        }
        PacketWriter writer = new PacketWriter().dd(DRC_OK);
        for (int i = 0; i < nregs; i++) {
            if ((map[i / 8] & (1 << (i % 8))) != 0) {
                registerSet.appendValue(writer, registers.get(i));
            }
        }
        sendReply(writer);
    }

    private void writeRegister(PacketReader reader) {
        reader.dd(); // tid
        RegisterSet.Register register = registerSet.registers.get((int) reader.dd());
        int rvtype = (int) reader.dd() - 3;
        if (rvtype != -2) { // RVT_INT
            throw new IllegalArgumentException("Register " + register.name + " written with a value of type " + rvtype);
        }
        long value = reader.dq() - 1;
        reader.finish();
        if (registerSet.writeInteger(register, value)) {
            sendReply(new PacketWriter().dd(DRC_OK));
        } else {
            sendReply(new PacketWriter().dd(DRC_FAILED).str("unidbg cannot write register " + register.name));
        }
    }

    private void readMemory(PacketReader reader) {
        long address = reader.ea();
        int size = (int) reader.dd();
        reader.finish();
        byte[] data;
        try {
            data = emulator.getBackend().mem_read(address, size);
        } catch (BackendException e) { // Not mapped: the client shows the memory as unknown
            sendReply(new PacketWriter().dd(-1).str(String.format("Cannot read 0x%x bytes at 0x%x", size, address)));
            return;
        }
        sendReply(new PacketWriter().dd(data.length).bytes(data));
    }

    private void writeMemory(PacketReader reader) {
        long address = reader.ea();
        int size = (int) reader.dd();
        byte[] data = reader.bytes(size);
        reader.finish();
        try {
            emulator.getBackend().mem_write(address, data);
        } catch (BackendException e) {
            sendReply(new PacketWriter().dd(-1).str(String.format("Cannot write 0x%x bytes at 0x%x", size, address)));
            return;
        }
        sendReply(new PacketWriter().dd(size));
    }

    /**
     * The memory as the Linux server lists it: the maps with the path of their module, the stack, the page calls
     * return to, and the code of the hooks.
     */
    private void getMemoryInfo() {
        Memory memory = emulator.getMemory();
        List<long[]> regions = new ArrayList<>();
        List<String> names = new ArrayList<>();
        for (MemoryMap map : memory.getMemoryMap()) {
            Module module = memory.findModuleByAddress(map.base);
            regions.add(new long[]{map.base, map.size, map.prot});
            names.add(module == null ? "" : module.getPath());
        }
        regions.add(new long[]{Memory.STACK_BASE - memory.getStackSize(), memory.getStackSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE});
        names.add("[stack]");
        SvcMemory svcMemory = emulator.getSvcMemory();
        regions.add(new long[]{svcMemory.getBase(), svcMemory.getSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC});
        names.add("[svc]");
        regions.add(new long[]{emulator.getReturnAddress(), emulator.getPageAlign(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC});
        names.add("");

        Integer[] order = new Integer[regions.size()];
        for (int i = 0; i < order.length; i++) {
            order[i] = i;
        }
        Arrays.sort(order, (i1, i2) -> Long.compareUnsigned(regions.get(i1)[0], regions.get(i2)[0]));
        int bitness = emulator.is64Bit() ? 2 : 1;
        PacketWriter areas = new PacketWriter().dd(regions.size());
        for (int i : order) {
            long[] region = regions.get(i);
            int prot = (int) region[2];
            int perm = 0;
            if ((prot & UnicornConst.UC_PROT_READ) != 0) {
                perm |= SEGPERM_READ;
            }
            if ((prot & UnicornConst.UC_PROT_WRITE) != 0) {
                perm |= SEGPERM_WRITE;
            }
            if ((prot & UnicornConst.UC_PROT_EXEC) != 0) {
                perm |= SEGPERM_EXEC;
            }
            areas.ea(0).ea(region[0]).ea(region[1]).dd(perm | (bitness << 4)).str(names.get(i)).str("");
        }
        byte[] packed = areas.toByteArray();
        if (Arrays.equals(packed, lastMemoryInfo)) {
            sendReply(new PacketWriter().dd(DRC_NOCHG - DRC_IDBSEG).str(""));
        } else {
            lastMemoryInfo = packed;
            sendReply(new PacketWriter().dd(DRC_OK - DRC_IDBSEG).bytes(packed));
        }
    }

    /**
     * Adds and deletes breakpoints of the client: software ones only, the type the Linux server writes to memory.
     * Addresses are sent as deltas to the one before; in 32-bit code the Thumb bit marks a Thumb breakpoint.
     */
    private void updateBreakPoints(PacketReader reader) {
        int nadd = (int) reader.dd();
        int ndel = (int) reader.dd();
        long[] addAddresses = new long[nadd];
        int[] addTypes = new int[nadd];
        long ea = 0;
        for (int i = 0; i < nadd; i++) {
            ea += reader.ea();
            addAddresses[i] = ea;
            reader.dd(); // size: none for a software breakpoint
            addTypes[i] = (int) reader.dd();
            reader.dd(); // pid
            reader.dd(); // tid
        }
        long[] delAddresses = new long[ndel];
        ea = 0;
        for (int i = 0; i < ndel; i++) {
            ea += reader.ea();
            delAddresses[i] = ea;
            reader.bytes(reader.db()); // The original bytes: none are written over
            int type = (int) reader.dd();
            reader.dd(); // pid
            reader.dd(); // tid
            if (type != BPT_SOFT) {
                throw new IllegalArgumentException("Deleting a breakpoint of type " + type);
            }
        }
        reader.finish();

        int count = 0;
        PacketWriter results = new PacketWriter();
        for (int i = 0; i < nadd; i++) {
            if (addTypes[i] != BPT_SOFT) {
                log.warn("Refused a breakpoint of type {} at 0x{}: only software breakpoints are supported", addTypes[i], Long.toHexString(addAddresses[i]));
                results.db(BPT_BAD_TYPE);
                continue;
            }
            byte[] original = setClientBreakPoint(addAddresses[i]);
            if (original == null) {
                results.db(BPT_READ_ERROR);
            } else {
                results.db(BPT_OK).db(original.length).bytes(original);
                count++;
            }
        }
        for (int i = 0; i < ndel; i++) {
            long address = emulator.is32Bit() ? delAddresses[i] & ~1L : delAddresses[i];
            Boolean added = clientBreakPoints.remove(address);
            if (added != null) {
                if (added) {
                    removeBreakPoint(address);
                }
                results.db(BPT_OK);
                count++;
            } else {
                log.warn("The client deleted a breakpoint at 0x{} it had not set", Long.toHexString(address));
                results.db(BPT_WRITE_ERROR);
            }
        }
        sendReply(new PacketWriter().dd(DRC_OK).dd(count).bytes(results.toByteArray()));
    }

    /**
     * Sets a breakpoint of the client; returns the bytes it covers, as the Linux server would write over them, or
     * null when not mapped.
     */
    private byte[] setClientBreakPoint(long ea) {
        boolean thumb = emulator.is32Bit() && (ea & 1) != 0;
        long address = ea & ~1L;
        Backend backend = emulator.getBackend();
        byte[] original;
        try {
            original = backend.mem_read(address, thumb ? 2 : 4);
            if (thumb && isThumb32(original)) {
                original = backend.mem_read(address, 4);
            }
        } catch (BackendException e) {
            return null;
        }
        if (!clientBreakPoints.containsKey(address)) {
            boolean add = !getBreakPoints().containsKey(address);
            if (add) {
                addBreakPoint(thumb ? address | 1 : address);
            }
            clientBreakPoints.put(address, add);
        }
        return original;
    }

    /**
     * Whether the Thumb instruction is 32-bit: bits 15 to 11 of its first half are 0x1d, 0x1e or 0x1f.
     */
    private static boolean isThumb32(byte[] code) {
        int first = ((code[1] & 0xff) << 8) | (code[0] & 0xff);
        return (first >> 11) >= 0x1d;
    }

    private void removeClientBreakPoints() {
        synchronized (clientBreakPoints) {
            for (Map.Entry<Long, Boolean> entry : clientBreakPoints.entrySet()) {
                if (entry.getValue()) {
                    removeBreakPoint(entry.getKey());
                }
            }
            clientBreakPoints.clear();
        }
    }

    private void sendReply(PacketWriter writer) {
        sendPacket(RPC_OK, writer.toByteArray());
    }

    private void sendPacket(int code, byte[] data) {
        if (log.isDebugEnabled()) {
            log.debug("-> code={} data={}", code, Hex.encodeHexString(data));
        }
        ByteBuffer buffer = ByteBuffer.allocate(data.length + 5);
        buffer.putInt(data.length);
        buffer.put((byte) code);
        buffer.put(data);
        sendData(buffer.array());
    }

    @Override
    protected final void onHitBreakPoint(Emulator<?> emulator, long address) {
        throw new IllegalStateException("Stops are served by loop");
    }

    /**
     * The emulator closes: an attached client learns that the process exited, and the session ends before the
     * server stops.
     */
    @Override
    protected final boolean onDebuggerExit() {
        if (!sessionAttached) {
            return true;
        }
        addEvent(DebugEvent.exited(pid, 0));
        while (isDebuggerConnected() && isServerRunning()) {
            Request request;
            try {
                request = targetRequests.poll(50, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (request != null) {
                serveTargetRequest(request);
            }
        }
        return true;
    }

    @Override
    public String toString() {
        return "IDA android";
    }
}
