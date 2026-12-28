package com.github.unidbg.arm;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.KvmFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The backends to test: those that run everywhere, and those the machine has to have. -Dtest.hypervisor=true tests the
 * hypervisor on an Apple Silicon Mac whose java is signed for it, see backend/hypervisor/README.md, and -Dtest.kvm=true
 * tests KVM on ARM64 Linux, both with 64-bit code. -Dtest.kvm32=true tests KVM with 32-bit code, which takes a CPU that has
 * AArch32 at EL1, like the Cortex-A72 of a Raspberry Pi 4.
 */
public final class TestBackends {

    private TestBackends() {
    }

    public static List<BackendFactory> of(boolean is64Bit) {
        List<BackendFactory> factories = new ArrayList<>(Arrays.asList(new Unicorn2Factory(false), new DynarmicFactory(false)));
        if (is64Bit && Boolean.getBoolean("test.hypervisor")) {
            factories.add(new HypervisorFactory(false));
        }
        if (Boolean.getBoolean(is64Bit ? "test.kvm" : "test.kvm32")) {
            factories.add(new KvmFactory(false));
        }
        return factories;
    }

    /**
     * @param feature as /proc/cpuinfo names it
     * @return whether the CPU of the guest has it: with KVM that is the one of the host, and the others have those that are asked for
     */
    static boolean hasFeature(BackendFactory factory, String feature) throws IOException {
        return !(factory instanceof KvmFactory) || Files.readAllLines(Paths.get("/proc/cpuinfo")).stream()
                .anyMatch(line -> line.startsWith("Features") && Arrays.asList(line.split(" ")).contains(feature));
    }
}
