package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.function.UnaryOperator;

/**
 * The ports that a process leaves for its children with mach_ports_register: libxpc does with that to launchd, which it asks for in the
 * child.
 */
final class RegisteredPorts implements Mach {

    private static final Logger log = LoggerFactory.getLogger(RegisteredPorts.class);

    private static final int TASK_PORT_REGISTER_MAX = 3;

    /** The library checks that it is a send right, also without one. */
    private static final PortRight NONE = PortRight.createInvalid(MACH_MSG_TYPE_MOVE_SEND, MACH_PORT_NULL);

    private final PortRight[] rights = {NONE, NONE, NONE};

    int register(List<PortRight> ports) {
        if (ports.size() > TASK_PORT_REGISTER_MAX) {
            ports.forEach(PortRight::release);
            return KERN_INVALID_ARGUMENT;
        }
        for (int i = 0; i < TASK_PORT_REGISTER_MAX; i++) {
            rights[i].release();
            rights[i] = i < ports.size() ? ports.get(i) : NONE;
        }
        return KERN_SUCCESS;
    }

    /**
     * @param single whether it has them one by one, not as an array
     * @return the reply with all of them, whether there is one or not
     */
    MachMessage lookUp(MachMessage request, boolean single) {
        PortRight[] copies = copy(UnaryOperator.identity());
        return single ? request.createReply(copies) : request.createArrayReply(copies);
    }

    /**
     * @param toOwn gives the port that a process has for one of its parent, null for none
     */
    void inherit(RegisteredPorts parent, UnaryOperator<MachPort> toOwn) {
        System.arraycopy(parent.copy(toOwn), 0, rights, 0, TASK_PORT_REGISTER_MAX);
    }

    private PortRight[] copy(UnaryOperator<MachPort> toOwn) {
        PortRight[] copies = new PortRight[TASK_PORT_REGISTER_MAX];
        for (int i = 0; i < TASK_PORT_REGISTER_MAX; i++) {
            MachPort port = rights[i].isValid() ? toOwn.apply(rights[i].port) : null;
            if (rights[i].isValid() && port == null) {
                log.warn("The child does not get the port {} that its parent has left for it", rights[i].port);
            }
            copies[i] = port == null ? NONE : port.copySend();
        }
        return copies;
    }

}
