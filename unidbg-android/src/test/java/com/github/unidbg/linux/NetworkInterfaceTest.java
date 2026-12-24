package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidARMEmulator;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.file.NetworkIF;
import com.github.unidbg.linux.file.SocketIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.sun.jna.Pointer;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * A syscall handler with network interfaces of its own instead of those of the host.
 */
public class NetworkInterfaceTest {

    private static final int SIOCGIFNAME = 0x8910;
    private static final int SIOCGIFCONF = 0x8912;
    private static final int SIOCGIFFLAGS = 0x8913;
    private static final int SIOCGIFADDR = 0x8915;
    private static final int SIOCGIFBRDADDR = 0x8919;
    private static final int SIOCGIFHWADDR = 0x8927;
    private static final int SIOCGIFINDEX = 0x8933;

    private static final byte[] WLAN_ADDRESS = {10, 11, 12, 13};
    private static final byte[] WLAN_HW_ADDRESS = {2, 0x11, 0x22, 0x33, 0x44, 0x55};

    private static List<NetworkIF> createNetworkIFs() throws IOException {
        return Arrays.asList(
                new NetworkIF(1, "lo", ipv4(127, 0, 0, 1)),
                new NetworkIF(23, "wlan0", (Inet4Address) InetAddress.getByAddress(WLAN_ADDRESS), ipv4(10, 11, 12, 255), WLAN_HW_ADDRESS));
    }

    private static Inet4Address ipv4(int a, int b, int c, int d) throws IOException {
        return (Inet4Address) InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
    }

    private static final List<BackendFactory> FACTORIES = Collections.singletonList(new Unicorn2Factory(false));

    private AndroidEmulator emulator;
    private Module libc;
    private Pointer buffer;

    @Test
    public void arm64() throws IOException {
        check(new AndroidARM64Emulator("test", null, FACTORIES) {
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return new ARM64SyscallHandler(svcMemory) {
                    @Override
                    public List<NetworkIF> getNetworkIFs() throws IOException {
                        return createNetworkIFs();
                    }
                };
            }
        }, "arm64-v8a");
    }

    @Test
    public void arm32() throws IOException {
        check(new AndroidARMEmulator("test", null, FACTORIES) {
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return new ARM32SyscallHandler(svcMemory) {
                    @Override
                    public List<NetworkIF> getNetworkIFs() throws IOException {
                        return createNetworkIFs();
                    }
                };
            }
        }, "armeabi-v7a");
    }

    private void check(AndroidEmulator androidEmulator, String abi) throws IOException {
        try (AndroidEmulator emulator = androidEmulator) {
            this.emulator = emulator;
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(23));
            Module module = memory.load(new File("src/test/native/android/libs/" + abi + "/libblocking_io.so"));
            libc = memory.findModule("libc.so");
            buffer = memory.malloc(0x1000, true).getPointer();

            assertEquals(119, module.callFunction(emulator, "interface_address").intValue()); // SIOCGIFCONF gives them all
            checkIoctl(SocketIO.SOCK_DGRAM);
            checkIoctl(SocketIO.SOCK_STREAM);
            checkNetLink();
        }
    }

    private int call(String function, Object... args) {
        return libc.callFunction(emulator, function, args).intValue();
    }

    private int ioctl(int fd, int request, String name) {
        buffer.setString(0, name);
        return call("ioctl", fd, request, buffer);
    }

    private int errno() {
        return UnidbgPointer.pointer(emulator, libc.callFunction(emulator, "__errno")).getInt(0);
    }

    /**
     * Asks for the list with a buffer of this size and returns the size that is used.
     */
    private int list(int fd, int size, boolean withBuffer) {
        Pointer conf = buffer.share(0x800);
        conf.setInt(0, size);
        ((UnidbgPointer) conf.share(emulator.getPointerSize())).setPointer(0, withBuffer ? buffer : null);
        buffer.setMemory(0, 0x100, (byte) 0);
        assertEquals(0, call("ioctl", fd, SIOCGIFCONF, conf));
        return conf.getInt(0);
    }

    private void checkList(int fd) {
        int one = emulator.is64Bit() ? 40 : 32;
        assertEquals(one * 2, list(fd, 0, false));
        assertEquals(one * 2, list(fd, 0x100, true));
        assertEquals("lo", buffer.getString(0));
        assertEquals("wlan0", buffer.getString(one));
        assertArrayEquals(WLAN_ADDRESS, buffer.getByteArray(one + 20, 4));
        assertEquals(one, list(fd, one * 2 - 1, true));
        assertEquals("lo", buffer.getString(0));
        assertEquals("", buffer.getString(one));
    }

    private void checkIoctl(int type) {
        int fd = call("socket", SocketIO.AF_INET, type, 0);
        checkList(fd);
        assertEquals(0, ioctl(fd, SIOCGIFADDR, "wlan0"));
        assertEquals(SocketIO.AF_INET, buffer.getShort(16));
        assertArrayEquals(WLAN_ADDRESS, buffer.getByteArray(20, 4));

        assertEquals(0, ioctl(fd, SIOCGIFFLAGS, "wlan0"));
        assertEquals(SocketIO.IFF_UP | SocketIO.IFF_RUNNING | SocketIO.IFF_BROADCAST | SocketIO.IFF_MULTICAST, buffer.getShort(16));
        assertEquals(0, ioctl(fd, SIOCGIFFLAGS, "lo"));
        assertEquals(SocketIO.IFF_UP | SocketIO.IFF_RUNNING | SocketIO.IFF_LOOPBACK, buffer.getShort(16));

        assertEquals(0, ioctl(fd, SIOCGIFBRDADDR, "wlan0"));
        assertEquals(SocketIO.AF_INET, buffer.getShort(16));
        assertArrayEquals(new byte[]{10, 11, 12, (byte) 255}, buffer.getByteArray(20, 4));
        assertEquals(0, ioctl(fd, SIOCGIFBRDADDR, "lo"));
        assertArrayEquals(new byte[4], buffer.getByteArray(20, 4));

        assertEquals(0, ioctl(fd, SIOCGIFHWADDR, "wlan0"));
        assertEquals(1, buffer.getShort(16)); // ARPHRD_ETHER
        assertArrayEquals(WLAN_HW_ADDRESS, buffer.getByteArray(18, 6));
        assertEquals(-1, ioctl(fd, SIOCGIFHWADDR, "lo"));
        assertEquals("what an app gets", UnixEmulator.EACCES, errno());

        assertEquals(0, ioctl(fd, SIOCGIFINDEX, "wlan0"));
        assertEquals(23, buffer.getInt(16));
        buffer.setString(0, "wlan0");
        assertEquals(23, call("if_nametoindex", buffer));

        buffer.setInt(16, 23);
        assertEquals(0, call("ioctl", fd, SIOCGIFNAME, buffer));
        assertEquals("wlan0", buffer.getString(0));

        assertEquals(-1, ioctl(fd, SIOCGIFADDR, "wlan1"));
        assertEquals(UnixEmulator.ENODEV, errno());
        buffer.setInt(16, 24);
        assertEquals(-1, call("ioctl", fd, SIOCGIFNAME, buffer));
        assertEquals(UnixEmulator.ENODEV, errno());
    }

    private void checkNetLink() {
        int fd = call("socket", SocketIO.AF_NETLINK, SocketIO.SOCK_DGRAM, 0);
        ByteBuffer request = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
        request.putInt(20).putShort((short) 0x16).putShort((short) 0x201); // RTM_GETADDR with NLM_F_REQUEST and NLM_F_MATCH
        buffer.write(0, request.array(), 0, 20);
        assertEquals(20, call("write", fd, buffer, 20));

        int size = call("read", fd, buffer, 0x1000);
        String response = new String(buffer.getByteArray(0, size), StandardCharsets.ISO_8859_1);
        int wlan = buffer.getInt(0); // after the message for lo
        assertEquals(23, buffer.getInt(wlan + 20)); // ifa_index
        assertEquals(size, wlan + buffer.getInt(wlan));
        assertTrue(response.indexOf(new String(WLAN_ADDRESS, StandardCharsets.ISO_8859_1)) > wlan);
        assertTrue(response.indexOf("wlan0") > wlan);
    }

}
