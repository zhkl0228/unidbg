package com.github.unidbg.debugger.gdb;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.debugger.AbstractDebugServer;
import com.github.unidbg.debugger.DebugRunnable;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * A server of the GDB remote serial protocol.
 * <p>
 * The server thread frames the packets, acknowledges them and answers the ones about the server itself. The ones
 * about the target (registers, memory, breakpoints, resuming) are served on the emulation thread while it is stopped
 * in {@link #loop}: backends such as Hypervisor take register access only from the thread that runs the code, and
 * the target cannot change under a reply. A client that asks while the target runs gets its answer at the next stop.
 * <p>
 * The registers are described to the client in a target description (target.xml), so the register packets need no
 * knowledge of the client's defaults.
 */
public abstract class GdbRemoteServer extends AbstractDebugServer {

    private static final Logger log = LoggerFactory.getLogger(GdbRemoteServer.class);

    private static final int SIGINT = 2;
    private static final int SIGTRAP = 5;

    /**
     * The only thread there is: the one that runs the code.
     */
    protected static final String THREAD_ID = "1";

    /**
     * Packets the clients send that are left unsupported, which they are told with the empty reply.
     */
    private static final Set<String> UNSUPPORTED_PACKETS = new HashSet<>();

    static {
        Collections.addAll(UNSUPPORTED_PACKETS,
                "vMustReplyEmpty", // gdb: the empty reply is the one it must get
                "vCont?", // gdb, lldb: without vCont they resume with c and s
                "qTStatus"); // gdb: no tracepoints
    }

    /**
     * A register as the target description lists it. Its number for the client is its index in the list.
     */
    protected static final class Register {
        final String name;
        final int bitSize;
        final String type;
        final int regId;

        Register(String name, int bitSize, String type, int regId) {
            this.name = name;
            this.bitSize = bitSize;
            this.type = type;
            this.regId = regId;
        }
    }

    protected final List<Register> registers;
    private final String targetXml;

    private final ByteArrayOutputStream packetData = new ByteArrayOutputStream();
    private boolean inPacket;
    private final char[] checksum = new char[2];
    private int checksumLength = -1;
    private boolean noAckMode;
    private volatile String lastPacket;

    /**
     * The client names the thread at the end of each register packet, as ";thread:0001;".
     */
    private volatile boolean threadSuffix;

    /**
     * Packets about the target, waiting for the emulation thread to stop and serve them, in order.
     */
    private final BlockingQueue<String> targetPackets = new LinkedBlockingQueue<>();

    /**
     * The client resumed the target, and waits for the reply to the next stop.
     */
    private volatile boolean resumed;

    /**
     * The client asked to stop the running target.
     */
    private volatile boolean interrupted;

    private int stopSignal = SIGTRAP;

    /**
     * Breakpoints the client inserted, by address without the Thumb bit: the harness's own ones at the same addresses
     * stay when the client removes its own.
     */
    private final Set<Long> clientBreakPoints = new HashSet<>();

    protected GdbRemoteServer(Emulator<?> emulator, int port) {
        super(emulator, port);

        registers = emulator.is32Bit() ? arm32Registers() : arm64Registers();
        targetXml = createTargetXml();
    }

    private static List<Register> arm64Registers() {
        List<Register> list = new ArrayList<>(34);
        for (int i = 0; i <= 28; i++) {
            list.add(new Register("x" + i, 64, null, Arm64Const.UC_ARM64_REG_X0 + i));
        }
        list.add(new Register("x29", 64, null, Arm64Const.UC_ARM64_REG_X29));
        list.add(new Register("x30", 64, null, Arm64Const.UC_ARM64_REG_X30));
        list.add(new Register("sp", 64, "data_ptr", Arm64Const.UC_ARM64_REG_SP));
        list.add(new Register("pc", 64, "code_ptr", Arm64Const.UC_ARM64_REG_PC));
        list.add(new Register("cpsr", 32, null, Arm64Const.UC_ARM64_REG_NZCV));
        return list;
    }

    private static List<Register> arm32Registers() {
        List<Register> list = new ArrayList<>(17);
        for (int i = 0; i <= 12; i++) {
            list.add(new Register("r" + i, 32, null, ArmConst.UC_ARM_REG_R0 + i));
        }
        list.add(new Register("sp", 32, "data_ptr", ArmConst.UC_ARM_REG_SP));
        list.add(new Register("lr", 32, null, ArmConst.UC_ARM_REG_LR));
        list.add(new Register("pc", 32, "code_ptr", ArmConst.UC_ARM_REG_PC));
        list.add(new Register("cpsr", 32, null, ArmConst.UC_ARM_REG_CPSR));
        return list;
    }

    private String createTargetXml() {
        StringBuilder builder = new StringBuilder();
        builder.append("<?xml version=\"1.0\"?>\n");
        builder.append("<!DOCTYPE target SYSTEM \"gdb-target.dtd\">\n");
        builder.append("<target version=\"1.0\">\n");
        if (emulator.is32Bit()) {
            builder.append("<architecture>arm</architecture>\n");
            builder.append("<feature name=\"org.gnu.gdb.arm.core\">\n");
        } else {
            builder.append("<architecture>aarch64</architecture>\n");
            builder.append("<feature name=\"org.gnu.gdb.aarch64.core\">\n");
        }
        for (int i = 0; i < registers.size(); i++) {
            Register register = registers.get(i);
            builder.append("<reg name=\"").append(register.name).append("\" bitsize=\"").append(register.bitSize).append('"');
            builder.append(" regnum=\"").append(i).append('"');
            if (register.type != null) {
                builder.append(" type=\"").append(register.type).append('"');
            }
            builder.append(registerAttributes(i, register));
            builder.append("/>\n");
        }
        builder.append("</feature>\n");
        builder.append("</target>\n");
        return builder.toString();
    }

    @Override
    protected void onServerStart() {
        List<Module> loaded = new ArrayList<>(emulator.getMemory().getLoadedModules());
        loaded.sort(Comparator.comparingLong(m -> m.base));
        for (Module module : loaded) {
            System.err.println("[0x" + Long.toHexString(module.base) + "]" + module.name);
        }
    }

    /**
     * More attributes of a register in the target description, each with a leading space.
     */
    protected String registerAttributes(int regnum, Register register) {
        return "";
    }

    @Override
    protected void onDebuggerConnected() {
        inPacket = false;
        checksumLength = -1;
        noAckMode = false;
        threadSuffix = false;
        lastPacket = null;
        targetPackets.clear();
        resumed = false;
        interrupted = false;
    }

    @Override
    protected final void processInput(ByteBuffer input) {
        input.flip();
        while (input.hasRemaining()) {
            byte b = input.get();
            if (!inPacket) {
                switch (b) {
                    case '+': // The client received our last packet
                        break;
                    case '-': // The client asks for our last packet again
                        if (lastPacket == null) {
                            log.warn("The client asked again for a packet before any was sent");
                        } else {
                            send(lastPacket);
                        }
                        break;
                    case 0x03:
                        interrupt();
                        break;
                    case '$':
                        inPacket = true;
                        checksumLength = -1;
                        packetData.reset();
                        break;
                    default:
                        log.warn("Ignored byte 0x{} from the client outside a packet", String.format("%02x", b & 0xff));
                        break;
                }
            } else if (checksumLength < 0) {
                if (b == '#') {
                    checksumLength = 0;
                } else {
                    packetData.write(b);
                }
            } else {
                checksum[checksumLength++] = (char) b;
                if (checksumLength == checksum.length) {
                    inPacket = false;
                    onPacket(packetData.toByteArray(), new String(checksum));
                }
            }
        }
        input.clear();
    }

    private void onPacket(byte[] data, String checksum) {
        String packet = new String(data, StandardCharsets.ISO_8859_1);
        if (!noAckMode) { // Without acknowledgments the checksum is sent but not checked
            int sum = 0;
            for (byte b : data) {
                sum += b & 0xff;
            }
            if (!String.format("%02x", sum & 0xff).equalsIgnoreCase(checksum)) {
                log.warn("Bad checksum {} of packet: {}", checksum, Hex.encodeHexString(data));
                send("-");
                return;
            }
            send("+");
        }
        if (log.isDebugEnabled()) {
            log.debug("<- {}", packet);
        }

        if (isTargetPacket(packet)) {
            targetPackets.add(packet);
            return;
        }
        String reply;
        try {
            reply = serveServerPacket(packet);
        } catch (RuntimeException e) {
            log.warn("Failed to serve packet: {}", packet, e);
            reply = "E01";
        }
        sendPacket(reply);
    }

    /**
     * Whether the packet is about the target, served by the emulation thread when stopped.
     */
    private boolean isTargetPacket(String packet) {
        switch (packet.charAt(0)) {
            case '?':
            case 'g':
            case 'G':
            case 'p':
            case 'P':
            case 'm':
            case 'M':
            case 'c':
            case 's':
            case 'D':
                return true;
            case 'Z':
            case 'z': // Software and hardware breakpoints: the backend decides how to break either way
                return packet.startsWith("Z0,") || packet.startsWith("z0,") || packet.startsWith("Z1,") || packet.startsWith("z1,");
            default:
                return isExtraTargetPacket(packet);
        }
    }

    /**
     * Whether the packet is one about the target of a client's own dialect.
     */
    protected boolean isExtraTargetPacket(String packet) {
        return false;
    }

    /**
     * Serves a packet about the target of a client's own dialect, on the emulation thread while stopped.
     */
    protected String serveExtraTargetPacket(String packet) {
        throw new IllegalStateException("Not a packet about the target: " + packet);
    }

    /**
     * The features of the server, as the reply to qSupported lists them.
     */
    protected String supportedFeatures() {
        return "PacketSize=4000;qXfer:features:read+;QStartNoAckMode+";
    }

    /**
     * Whether the packet is not one of those the clients are known to send that are left unsupported.
     */
    protected boolean isUnknownPacket(String packet) {
        return !UNSUPPORTED_PACKETS.contains(packet);
    }

    /**
     * Serves a packet about the server itself, on the server thread.
     */
    private String serveServerPacket(String packet) {
        if (packet.startsWith("qSupported")) {
            return supportedFeatures();
        }
        String targetXmlRead = "qXfer:features:read:target.xml:";
        if (packet.startsWith(targetXmlRead)) {
            return readXfer(targetXml, packet.substring(targetXmlRead.length()));
        }
        switch (packet) {
            case "QStartNoAckMode": // The client acknowledges this reply, then neither side does any more
                noAckMode = true;
                return "OK";
            case "qC":
                return "QC" + THREAD_ID;
            case "qfThreadInfo":
                return "m" + THREAD_ID;
            case "qsThreadInfo":
                return "l";
            case "qAttached":
                return "1";
            case "!":
                return "OK";
            case "k": // As on a device: the process is gone
                log.info("The client killed the process");
                shutdownServer();
                System.exit(9);
                return "";
        }
        switch (packet.charAt(0)) {
            case 'H': { // Hg or Hc and a thread: 0 for any, -1 for all
                String thread = packet.substring(2);
                if ("0".equals(thread) || "-1".equals(thread) || THREAD_ID.equals(thread)) {
                    return "OK";
                }
                throw new IllegalArgumentException("Unknown thread " + thread);
            }
            case 'T': // Whether a thread is alive
                return THREAD_ID.equals(packet.substring(1)) ? "OK" : "E01";
        }
        String reply = serveExtraPacket(packet);
        if (reply != null) {
            return reply;
        }
        if (isUnknownPacket(packet)) {
            log.warn("Unsupported packet: {}", packet);
        }
        return "";
    }

    /**
     * Serves a packet of a client's own dialect, on the server thread; null when it is not one.
     */
    protected String serveExtraPacket(String packet) {
        return null;
    }

    /**
     * Reads a part of an object of qXfer: the annex has the offset and the length, in hex.
     */
    protected static String readXfer(String object, String annex) {
        int comma = annex.indexOf(',');
        int offset = Integer.parseInt(annex.substring(0, comma), 16);
        int length = Integer.parseInt(annex.substring(comma + 1), 16);
        if (offset >= object.length()) {
            return "l";
        }
        int end = offset + length;
        if (end >= object.length()) {
            return "l" + object.substring(offset);
        }
        return "m" + object.substring(offset, end);
    }

    private void interrupt() {
        interrupted = true;
        setSingleStep(1); // Stops at the next instruction the target runs
    }

    /**
     * Serves the client while stopped, until it resumes the target or the server stops.
     */
    @Override
    protected final void loop(Emulator<?> emulator, long address, int size, DebugRunnable<?> runnable) throws Exception {
        if (address <= 0) {
            return;
        }
        stopSignal = interrupted ? SIGINT : SIGTRAP;
        interrupted = false;
        if (resumed) {
            resumed = false;
            sendPacket(stopReply());
        }
        while (true) {
            String packet = targetPackets.poll(50, TimeUnit.MILLISECONDS);
            if (packet == null) {
                if (!isServerRunning()) {
                    return;
                }
                continue;
            }
            if (serveTargetPacket(packet)) {
                return;
            }
        }
    }

    private String stopReply() {
        return String.format(Locale.US, "T%02xthread:%s;", stopSignal, THREAD_ID) + stopReplyExtras();
    }

    /**
     * The signal of the last stop. Called on the emulation thread.
     */
    protected final int getStopSignal() {
        return stopSignal;
    }

    /**
     * From now on the client names the thread at the end of each register packet.
     */
    protected final void enableThreadSuffix() {
        threadSuffix = true;
    }

    /**
     * The packet without the thread it names at its end, which must be the only thread there is.
     */
    private static String removeThreadSuffix(String packet) {
        int index = packet.lastIndexOf(";thread:");
        String thread = packet.substring(index + ";thread:".length(), packet.length() - 1);
        if (Long.parseLong(thread, 16) != Long.parseLong(THREAD_ID, 16)) {
            throw new IllegalArgumentException("Unknown thread " + thread);
        }
        return packet.substring(0, index);
    }

    /**
     * More pairs of a stop reply, each ending with ';'. Called on the emulation thread.
     */
    protected String stopReplyExtras() {
        return "";
    }

    /**
     * Serves a packet about the target, on the emulation thread; returns whether it resumed the target.
     */
    private boolean serveTargetPacket(String packet) {
        String reply;
        try {
            char kind = packet.charAt(0);
            String command = threadSuffix && (kind == 'g' || kind == 'G' || kind == 'p' || kind == 'P') ? removeThreadSuffix(packet) : packet;
            switch (kind) {
                case '?':
                    reply = stopReply();
                    break;
                case 'g':
                    reply = readRegisters();
                    break;
                case 'G':
                    writeRegisters(command.substring(1));
                    reply = "OK";
                    break;
                case 'p':
                    reply = readRegister(registers.get(Integer.parseInt(command.substring(1), 16)));
                    break;
                case 'P': {
                    int equals = command.indexOf('=');
                    writeRegister(registers.get(Integer.parseInt(command.substring(1, equals), 16)), command.substring(equals + 1));
                    reply = "OK";
                    break;
                }
                case 'm':
                    reply = readMemory(packet.substring(1));
                    break;
                case 'M':
                    reply = writeMemory(packet.substring(1));
                    break;
                case 'Z':
                case 'z':
                    setBreakPoint(packet.charAt(0) == 'Z', packet.substring(3));
                    reply = "OK";
                    break;
                case 'c':
                case 's':
                    if (packet.length() != 1) {
                        throw new IllegalArgumentException("Resuming at an address is not supported");
                    }
                    if (packet.charAt(0) == 's') {
                        setSingleStep(1);
                    }
                    resumed = true;
                    return true;
                case 'D':
                    if (!"D".equals(packet)) {
                        throw new IllegalArgumentException("Detaching a process by its id is not supported");
                    }
                    sendPacket("OK");
                    detachServer(); // Runs on without a client
                    return true;
                default:
                    reply = serveExtraTargetPacket(packet);
                    break;
            }
        } catch (RuntimeException e) {
            log.warn("Failed to serve packet: {}", packet, e);
            reply = "E01";
        }
        sendPacket(reply);
        return false;
    }

    private String readRegisters() {
        StringBuilder builder = new StringBuilder();
        for (Register register : registers) {
            builder.append(readRegister(register));
        }
        return builder.toString();
    }

    private void writeRegisters(String hex) {
        int length = 0;
        for (Register register : registers) {
            length += register.bitSize / 4;
        }
        if (hex.length() != length) {
            throw new IllegalArgumentException("Expected " + length + " hex digits of registers, got " + hex.length());
        }
        int offset = 0;
        for (Register register : registers) {
            int end = offset + register.bitSize / 4;
            writeRegister(register, hex.substring(offset, end));
            offset = end;
        }
    }

    /**
     * The value of the register as the register packets send it: hex in the target's byte order.
     */
    protected final String readRegister(Register register) {
        long value = emulator.getBackend().reg_read(register.regId).longValue();
        byte[] bytes = new byte[register.bitSize / 8];
        for (int i = 0; i < bytes.length; i++) { // In the target's order: little-endian
            bytes[i] = (byte) (value >>> (8 * i));
        }
        return Hex.encodeHexString(bytes);
    }

    private void writeRegister(Register register, String hex) {
        byte[] bytes = decodeHex(hex);
        if (bytes.length != register.bitSize / 8) {
            throw new IllegalArgumentException("Register " + register.name + " has " + register.bitSize / 8 + " bytes, got " + bytes.length);
        }
        long value = 0;
        for (int i = bytes.length - 1; i >= 0; i--) {
            value = (value << 8) | (bytes[i] & 0xff);
        }
        Backend backend = emulator.getBackend();
        if (register.bitSize == 64) {
            backend.reg_write(register.regId, value);
        } else {
            if (register.regId == ArmConst.UC_ARM_REG_PC && ARM.isThumb(backend)) {
                value |= 1; // The client writes the address; unicorn takes the instruction set from its low bit
            }
            backend.reg_write(register.regId, (int) value);
        }
    }

    private String readMemory(String args) {
        int comma = args.indexOf(',');
        long address = Long.parseUnsignedLong(args.substring(0, comma), 16);
        int length = Integer.parseInt(args.substring(comma + 1), 16);
        try {
            return Hex.encodeHexString(emulator.getBackend().mem_read(address, length));
        } catch (BackendException e) { // Not mapped: the client tells its user it cannot access the memory
            return "E14";
        }
    }

    private String writeMemory(String args) {
        int comma = args.indexOf(',');
        int colon = args.indexOf(':');
        long address = Long.parseUnsignedLong(args.substring(0, comma), 16);
        int length = Integer.parseInt(args.substring(comma + 1, colon), 16);
        byte[] data = decodeHex(args.substring(colon + 1));
        if (data.length != length) {
            throw new IllegalArgumentException("Expected " + length + " bytes to write, got " + data.length);
        }
        try {
            emulator.getBackend().mem_write(address, data);
            return "OK";
        } catch (BackendException e) {
            return "E14";
        }
    }

    /**
     * Inserts or removes a breakpoint of the client: the arguments are its address and kind, in hex.
     */
    private void setBreakPoint(boolean insert, String args) {
        int comma = args.indexOf(',');
        long address = Long.parseUnsignedLong(args.substring(0, comma), 16);
        boolean thumb = isThumbBreakPoint(Integer.parseInt(args.substring(comma + 1), 16));
        if (thumb && !emulator.is32Bit()) {
            throw new IllegalArgumentException("A Thumb breakpoint in 64-bit code");
        }
        if (insert) {
            if (!getBreakPoints().containsKey(address) && clientBreakPoints.add(address)) {
                addBreakPoint(thumb ? address | 1 : address);
            }
        } else if (clientBreakPoints.remove(address)) {
            removeBreakPoint(address);
        }
    }

    /**
     * Whether a breakpoint of the kind, as the arm and aarch64 target descriptions number the kinds, is in Thumb code.
     */
    private static boolean isThumbBreakPoint(int kind) {
        switch (kind) {
            case 2: // 16-bit Thumb
            case 3: // 32-bit Thumb
                return true;
            case 4: // ARM or A64
                return false;
            default:
                throw new IllegalArgumentException("Unknown breakpoint kind " + kind);
        }
    }

    private static byte[] decodeHex(String hex) {
        try {
            return Hex.decodeHex(hex.toCharArray());
        } catch (DecoderException e) {
            throw new IllegalArgumentException("Bad hex: " + hex, e);
        }
    }

    /**
     * Sends a packet: escapes its data and adds the checksum.
     */
    protected final synchronized void sendPacket(String data) {
        if (log.isDebugEnabled()) {
            log.debug("-> {}", data);
        }
        StringBuilder builder = new StringBuilder(data.length() + 4);
        builder.append('$');
        int sum = 0;
        for (int i = 0; i < data.length(); i++) {
            char c = data.charAt(i);
            if (c == '$' || c == '#' || c == '}' || c == '*') {
                builder.append('}');
                c ^= 0x20;
                sum += '}';
            }
            builder.append(c);
            sum += c;
        }
        builder.append('#').append(String.format("%02x", sum & 0xff));
        lastPacket = builder.toString();
        send(lastPacket);
    }

    private void send(String data) {
        sendData(data.getBytes(StandardCharsets.ISO_8859_1));
    }

    @Override
    protected final boolean onDebuggerExit() {
        if (isDebuggerConnected()) {
            sendPacket("W00");
        }
        return true;
    }

}
