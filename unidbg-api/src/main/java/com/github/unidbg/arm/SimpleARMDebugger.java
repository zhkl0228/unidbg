package com.github.unidbg.arm;

import com.github.unidbg.Emulator;

import com.github.unidbg.Module;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.debugger.FunctionCallListener;

import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;

import unicorn.ArmConst;

class SimpleARMDebugger extends AbstractARMDebugger implements Debugger {

    SimpleARMDebugger(Emulator<?> emulator) {
        super(emulator);
    }

    @Override
    public void traceFunctionCall(Module module, FunctionCallListener listener) {
        Backend backend = emulator.getBackend();
        TraceFunctionCall hook = new TraceFunctionCall32(emulator, listener);
        long begin = module == null ? 1 : module.base;
        long end = module == null ? 0 : module.base + module.size;
        backend.hook_add_new(hook, begin, end, emulator);
    }

    @Override
    final void showHelp(long address) {
        super.showHelp(address);
        System.out.println("s(blx): execute util BLX mnemonic, low performance");
        System.out.println();
        System.out.println("m(op) [size]: show memory, default size is 0x70, size may hex or decimal");
        System.out.println("mr0-mr7, mfp, mip, msp [size]: show memory of specified register");
        System.out.println("m(address) [size]: show memory of specified address, address must start with 0x");
        System.out.println("  append 's' to read as C string, e.g. mr0s, m0x1234s");
        System.out.println("  append 'std' to read as std::string, e.g. mr0std, m0x1234std");
        System.out.println("  append 'objc' to read ObjC class name, e.g. mr0objc, m0x1234objc");
        System.out.println();
        System.out.println("wr0-wr7, wfp, wip, wsp <value>: write specified register");
        System.out.println("wb(address), ws(address), wi(address) <value>: write (byte, short, integer) memory of specified address, address must start with 0x");
        showCommonHelp(address);
    }

    @Override
    protected int resolveWriteRegister(String command) {
        if (command.startsWith("wr") && command.length() == 3) {
            char c = command.charAt(2);
            if (c >= '0' && c <= '8') {
                int r = c - '0';
                return ArmConst.UC_ARM_REG_R0 + r;
            }
        } else if ("wfp".equals(command)) {
            return ArmConst.UC_ARM_REG_FP;
        } else if ("wip".equals(command)) {
            return ArmConst.UC_ARM_REG_IP;
        } else if ("wsp".equals(command)) {
            return ArmConst.UC_ARM_REG_SP;
        }
        return -1;
    }

    @Override
    protected void showWriteRegs(int reg) {
        ARM.showRegs(emulator, new int[] { reg });
    }

    @Override
    protected void showWriteHelp() {
        System.out.println("wr0-wr8, wfp, wip, wsp <value>: write specified register");
        System.out.println("wb(address), ws(address), wi(address) <value>: write (byte, short, integer) memory of specified address, address must start with 0x");
    }

    @Override
    protected int resolveRegister(String command, String[] nameOut) {
        if (command.startsWith("mr") && command.length() == 3) {
            char c = command.charAt(2);
            if (c >= '0' && c <= '7') {
                int r = c - '0';
                nameOut[0] = "r" + r;
                return ArmConst.UC_ARM_REG_R0 + r;
            }
        } else if ("mfp".equals(command)) {
            nameOut[0] = "fp";
            return ArmConst.UC_ARM_REG_FP;
        } else if ("mip".equals(command)) {
            nameOut[0] = "ip";
            return ArmConst.UC_ARM_REG_IP;
        } else if ("msp".equals(command)) {
            nameOut[0] = "sp";
            return ArmConst.UC_ARM_REG_SP;
        }
        return -1;
    }

    @Override
    protected Keystone createKeystone(boolean isThumb) {
        return new Keystone(KeystoneArchitecture.Arm, isThumb ? KeystoneMode.ArmThumb : KeystoneMode.Arm);
    }
}
