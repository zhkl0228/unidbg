package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.VoucherPort;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.IntSupplier;

/**
 * Further traps of Mach, which return a KERN_*.
 */
final class MachTraps implements Mach {

    private static final Logger log = LoggerFactory.getLogger(MachTraps.class);

    private static final String TASK_NAME = "name of the task"; // among the servicePorts

    private final DarwinSyscallHandler handler;

    MachTraps(DarwinSyscallHandler handler) {
        this.handler = handler;
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("_kernelrpc_mach_vm_purgable_control_trap", (emulator, arguments) ->
                controlPurgable(arguments.getLong(1), arguments.getInt(2), arguments.getPointer(3)));
        calls.put("semaphore_signal_all_trap", (emulator, arguments) -> {
            int result = handler.checkSemaphore(arguments.getInt(0));
            if (result == KERN_SUCCESS) {
                handler.getSemaphore(arguments.getInt(0)).signalAll();
            }
            return result;
        });
        calls.put("semaphore_wait_signal_trap", (emulator, arguments) -> waitAndSignal(emulator, arguments, -1));
        calls.put("semaphore_timedwait_signal_trap", (emulator, arguments) ->
                waitAndSignal(emulator, arguments, DarwinSyscallHandler.toMillis(arguments.getInt(2) & 0xffffffffL, arguments.getInt(3))));
        calls.put("task_for_pid", (emulator, arguments) -> getTask(emulator, arguments, () -> handler.ports.copyOut(handler.taskPort.makeSend())));
        calls.put("task_name_for_pid", (emulator, arguments) -> getTask(emulator, arguments, () -> handler.getServicePort(TASK_NAME)));
        calls.put("pid_for_task", this::getPid);
        calls.put("swtch", (emulator, arguments) -> {
            throw new ThreadContextSwitchException().setReturnValue(0);
        });
        calls.put("clock_sleep_trap", this::sleep);
        calls.put("mach_wait_until_trap", this::waitUntil);
        calls.put("_kernelrpc_mach_port_type_trap", this::getPortType);
        calls.put("_kernelrpc_mach_port_get_attributes_trap", (emulator, arguments) ->
                getPortAttributes(arguments.getInt(1), arguments.getInt(2), arguments.getPointer(3), arguments.getPointer(4)));
        calls.put("_kernelrpc_mach_port_request_notification_trap", (emulator, arguments) ->
                handler.ports.requestNotification(arguments.getInt(1), arguments.getInt(2), arguments.getInt(3), arguments.getInt(4), arguments.getInt(5), name -> arguments.getPointer(6).setInt(0, name)));
        calls.put("thread_get_special_reply_port", (emulator, arguments) -> handler.ports.createReplyPort());
        calls.put("host_create_mach_voucher_trap", this::createVoucher);
        calls.put("mach_voucher_extract_attr_recipe_trap", this::getVoucherRecipe);
        calls.put("mach_generate_activity_id", (emulator, arguments) -> generateActivityId(arguments.getInt(1), arguments.getPointer(2)));
    }

    private static final int MACH_ACTIVITY_ID_COUNT_MAX = 16;

    private long nextActivityId = 1;

    /**
     * @param count how many the caller wants, which follow each other
     * @param id    gets the first one
     */
    private int generateActivityId(int count, Pointer id) {
        if (count <= 0 || count > MACH_ACTIVITY_ID_COUNT_MAX) {
            return KERN_INVALID_ARGUMENT;
        }
        id.setLong(0, nextActivityId);
        nextActivityId += count;
        return KERN_SUCCESS;
    }

    /**
     * mach_port_name_t host, mach_voucher_attr_raw_recipe_array_t recipes, int recipes_size, mach_port_name_t *voucher
     */
    private int createVoucher(Emulator<?> emulator, Arguments arguments) {
        byte[] recipes = arguments.getPointer(1).getByteArray(0, arguments.getInt(2));
        try {
            arguments.getPointer(3).setInt(0, handler.ports.createVoucher(recipes));
            return KERN_SUCCESS;
        } catch (UnsupportedOperationException e) {
            log.warn("host_create_mach_voucher fails for unknown recipes: {}, LR={}", Hex.encodeHexString(recipes), emulator.getContext().getLRPointer(), e);
            return KERN_INVALID_ARGUMENT;
        }
    }

    /**
     * mach_port_name_t voucher_name, mach_voucher_attr_key_t key, mach_voucher_attr_raw_recipe_t recipe, mach_msg_type_number_t *recipe_size
     */
    private int getVoucherRecipe(Emulator<?> emulator, Arguments arguments) {
        MachPort port = handler.ports.getPort(arguments.getInt(0));
        if (!(port instanceof VoucherPort)) {
            return MACH_SEND_INVALID_DEST;
        }
        byte[] recipe = ((VoucherPort) port).getRecipe(arguments.getInt(1));
        Pointer size = arguments.getPointer(3);
        if (size.getInt(0) < recipe.length) {
            return KERN_NO_SPACE;
        }
        arguments.getPointer(2).write(0, recipe, 0, recipe.length);
        size.setInt(0, recipe.length);
        return KERN_SUCCESS;
    }

    private static final int VM_PURGABLE_SET_STATE = 0;
    private static final int VM_PURGABLE_GET_STATE = 1;
    private static final int VM_PURGABLE_NONVOLATILE = 0;
    private static final int VM_PURGABLE_VOLATILE = 1;
    private static final int VM_PURGABLE_EMPTY = 2;
    private static final int VM_PURGABLE_STATE_MASK = 3;

    private final Map<Long, Integer> purgableStates = new HashMap<>(); // by the address of memory that is not VM_PURGABLE_NONVOLATILE

    /**
     * Whether the kernel may take memory away that the guest can do without for now. It never does here, except when the
     * guest wants it to.
     *
     * @param state has the new one, and gets the last one
     */
    int controlPurgable(long address, int control, Pointer state) {
        int last = purgableStates.getOrDefault(address, VM_PURGABLE_NONVOLATILE);
        switch (control) {
            case VM_PURGABLE_SET_STATE: {
                int next = state.getInt(0) & VM_PURGABLE_STATE_MASK;
                if (next == VM_PURGABLE_NONVOLATILE) {
                    purgableStates.remove(address);
                } else if (next == VM_PURGABLE_VOLATILE || next == VM_PURGABLE_EMPTY) {
                    purgableStates.put(address, next);
                } else {
                    return KERN_INVALID_ARGUMENT;
                }
                break;
            }
            case VM_PURGABLE_GET_STATE:
                break;
            default:
                return KERN_INVALID_ARGUMENT;
        }
        state.setInt(0, last);
        return KERN_SUCCESS;
    }

    /**
     * Signals the second semaphore, and waits for the first one.
     */
    private int waitAndSignal(Emulator<?> emulator, Arguments arguments, long waitMillis) {
        int name = arguments.getInt(0);
        int result = handler.checkSemaphore(name);
        if (result == KERN_SUCCESS) {
            result = handler.signalSemaphore(arguments.getInt(1));
        }
        if (result != KERN_SUCCESS) {
            return result;
        }
        return waitMillis < 0 ? handler.waitForSemaphore(emulator, name) : handler.waitForSemaphore(emulator, handler.getSemaphore(name), waitMillis);
    }

    /**
     * The guest gets the port of no other process, also not of a child.
     *
     * @param port gives the name of the port
     */
    private int getTask(Emulator<?> emulator, Arguments arguments, IntSupplier port) {
        boolean known = arguments.getInt(1) == emulator.getPid() && handler.ports.getPort(arguments.getInt(0)) == handler.taskPort;
        arguments.getPointer(2).setInt(0, known ? port.getAsInt() : MACH_PORT_NULL);
        return known ? KERN_SUCCESS : KERN_FAILURE;
    }

    private int getPid(Emulator<?> emulator, Arguments arguments) {
        MachPort port = handler.ports.getPort(arguments.getInt(0));
        boolean known = port != null && (port == handler.taskPort || port == handler.servicePorts.get(TASK_NAME));
        arguments.getPointer(1).setInt(0, known ? emulator.getPid() : -1);
        return known ? KERN_SUCCESS : KERN_FAILURE;
    }

    private static final int TIME_ABSOLUTE = 0;
    private static final int TIME_RELATIVE = 1;

    /**
     * Sleeps by the clock of the system, and tells when it is over.
     */
    private int sleep(Emulator<?> emulator, Arguments arguments) {
        int name = arguments.getInt(0);
        int type = arguments.getInt(1);
        long seconds = arguments.getInt(2) & 0xffffffffL;
        int nanos = arguments.getInt(3);
        Pointer wakeTime = arguments.getPointer(4);
        if (name != MACH_PORT_NULL && handler.ports.getPort(name) != handler.servicePorts.get(DarwinSyscallHandler.SYSTEM_CLOCK_NAME)) {
            return KERN_FAILURE; // no other clock can do that
        }
        if (type != TIME_ABSOLUTE && type != TIME_RELATIVE || nanos < 0 || nanos >= TimeUnit.SECONDS.toNanos(1)) {
            return KERN_INVALID_VALUE;
        }
        long millis = DarwinSyscallHandler.toMillis(seconds, nanos);
        if (type == TIME_ABSOLUTE) {
            millis = Math.max(millis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime()), 0);
        }
        return handler.sleepThread(emulator, millis, interrupted -> {
            long now = System.nanoTime();
            wakeTime.setInt(0, (int) TimeUnit.NANOSECONDS.toSeconds(now));
            wakeTime.setInt(4, (int) (now % TimeUnit.SECONDS.toNanos(1)));
            return interrupted ? KERN_ABORTED : KERN_SUCCESS;
        });
    }

    /**
     * @see MachTime
     */
    private int waitUntil(Emulator<?> emulator, Arguments arguments) {
        long deadline = arguments.getLong(0);
        long millis = -1; // a kernel takes the time 0 for none
        if (deadline != 0) {
            millis = Math.max(TimeUnit.NANOSECONDS.toMillis(MachTime.toNanos(deadline - MachTime.now()) + TimeUnit.MILLISECONDS.toNanos(1) - 1), 0);
        }
        return handler.sleepThread(emulator, millis, interrupted -> interrupted ? KERN_ABORTED : KERN_SUCCESS);
    }

    private int getPortType(Emulator<?> emulator, Arguments arguments) {
        int type = handler.ports.getType(arguments.getInt(1));
        arguments.getPointer(2).setInt(0, type);
        return type == 0 ? KERN_INVALID_NAME : KERN_SUCCESS;
    }

    /**
     * @param count has how many integers there is room for, and gets how many there are
     */
    private int getPortAttributes(int name, int flavor, Pointer info, Pointer count) {
        int result = handler.ports.checkReceive(name);
        if (result != KERN_SUCCESS) {
            return result;
        }
        int[] attributes = handler.ports.getPort(name).getAttributes(flavor);
        if (count.getInt(0) < attributes.length) {
            return KERN_FAILURE;
        }
        info.write(0, attributes, 0, attributes.length);
        count.setInt(0, attributes.length);
        return KERN_SUCCESS;
    }

}
