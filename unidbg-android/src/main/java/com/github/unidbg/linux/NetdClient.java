package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.linux.file.SocketIO;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The libnetd_client.so that libc.so loads when it starts. Since Android 10 that connects to the service which resolves
 * names, without it libc.so asks DNS servers itself, which the process does not know. The rest of the library is about the
 * network that a socket belongs to. The libraries that come with unidbg are without it, and those of a whole system have it.
 */
class NetdClient extends VirtualModule<Void> {

    static final String NAME = "libnetd_client.so";

    /**
     * Each gets the address of the function of libc.so that it may replace.
     */
    private static final String[] KEEPING = {"Accept4", "Connect", "Sendmmsg", "Sendmsg", "Sendto", "Socket", "NetIdForResolv"};

    private static final byte[] SERVICE = "/dev/socket/dnsproxyd".getBytes(StandardCharsets.UTF_8);

    NetdClient(Emulator<?> emulator) {
        super(emulator, NAME);
    }

    @Override
    protected void onInitialize(Emulator<?> emulator, Void extra, Map<String, UnidbgPointer> symbols) {
        SvcMemory svcMemory = emulator.getSvcMemory();
        int size = 2 + SERVICE.length + 1;
        UnidbgPointer address = svcMemory.allocate(size, "sockaddr_un");
        address.setShort(0, SocketIO.AF_LOCAL);
        address.write(2, SERVICE, 0, SERVICE.length);

        UnidbgPointer keep = svcMemory.registerSvc(new Arm64Svc("netdClientInit") {
            @Override
            public long handle(Emulator<?> emulator) {
                return 0;
            }
        });
        for (String function : KEEPING) {
            symbols.put("netdClientInit" + function, keep);
        }

        UnidbgPointer dnsOpenProxy = svcMemory.registerSvc(new Arm64Svc("dnsOpenProxy") {
            @Override
            public long handle(Emulator<?> emulator) {
                return ((AndroidSyscallHandler) emulator.getSyscallHandler()).openLocalSocket(emulator, address, size);
            }
        });
        symbols.put("netdClientInitDnsOpenProxy", svcMemory.registerSvc(new Arm64Svc("netdClientInitDnsOpenProxy") {
            @Override
            public long handle(Emulator<?> emulator) {
                emulator.getContext().getPointerArg(0).setPointer(0, dnsOpenProxy);
                return 0;
            }
        }));
    }

}
