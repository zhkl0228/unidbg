package com.github.unidbg.arm;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.KvmFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The backends to test: those that run everywhere, and for 64-bit code those the machine has to have. -Dtest.hypervisor=true
 * tests the hypervisor on an Apple Silicon Mac whose java is signed for it, see backend/hypervisor/README.md, and
 * -Dtest.kvm=true tests KVM on ARM64 Linux.
 */
public final class TestBackends {

    private TestBackends() {
    }

    public static List<BackendFactory> of(boolean is64Bit) {
        List<BackendFactory> factories = new ArrayList<>(Arrays.asList(new Unicorn2Factory(false), new DynarmicFactory(false)));
        if (is64Bit && Boolean.getBoolean("test.hypervisor")) {
            factories.add(new HypervisorFactory(false));
        }
        if (is64Bit && Boolean.getBoolean("test.kvm")) {
            factories.add(new KvmFactory(false));
        }
        return factories;
    }
}
