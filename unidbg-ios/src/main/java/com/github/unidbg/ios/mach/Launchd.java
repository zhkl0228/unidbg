package com.github.unidbg.ios.mach;

import com.github.unidbg.ios.mach.XpcDictionary.Unsigned;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * What the bootstrap port leads to. Since iOS 8 libxpc sends launchd dictionaries, which have the number of a routine and of the
 * subsystem that it belongs to. Since iOS 15 the number of the routine is in the id of the message instead. Up to iOS 7 they are mig
 * routines.
 */
public final class Launchd implements MachService, Mach {

    private static final Logger log = LoggerFactory.getLogger(Launchd.class);

    private static final int CHECK_IN_7 = 402; // job_mig_check_in2
    private static final int REGISTER_7 = 403; // job_mig_register2
    private static final int LOOK_UP_7 = 404; // job_mig_look_up2

    private static final int REQUEST = 0x10000000;
    private static final int REQUEST_WAITING = XpcService.REQUEST_WAITING; // since iOS 14, since iOS 15 plus the routine
    private static final int ROUTINE_MASK = 0xffff;
    private static final int REPLY = 0x20000000;

    private static final int SERVICE_NAME_SIZE = 128;

    /**
     * What the trailer of its messages tells: it is the process 1, which libxpc makes sure of.
     */
    private static final int[] SENDER = {0, 0, -1, 0, 0, 0, 0, 1, 0, 1};

    // Of the subsystem 5
    private static final int REGISTER = 204; // for bootstrap_register
    private static final int CHECK_IN = 206; // for bootstrap_check_in
    private static final int LOOK_UP = 207; // for bootstrap_look_up
    // Of the subsystem 2
    private static final int COPY_BOOTSTRAP = 711; // what the process that has started it wants it to know
    // Of the subsystem 3
    private static final int SWAP = 301; // something about the manager of the services
    private static final int BOOTSTRAP = 800; // with the services at some paths
    private static final int ENTER_DOMAIN = 802; // the libraries and the environment that the process has started with
    private static final int GET_SERVICES = 803; // which are those of the process alone
    private static final int CONNECT = 804; // for a connection
    private static final int USER_SESSIONS = 904; // whether several people share the device, since iOS 16

    private static final int MANAGER_USER = 3; // VPROC_GSK_MGR_UID
    private static final int MANAGER_NAME = 6; // VPROC_GSK_MGR_NAME

    /**
     * What launchd fails with.
     */
    private static final long UNKNOWN_ROUTINE = 33;
    private static final long UNKNOWN_SERVICE = 3;
    private static final long BOOTSTRAP_UNKNOWN_SERVICE = 1102;

    private final Function<String, MachPort> services;
    private final Function<String, PortRight> ports;
    private final Map<String, PortRight> registered = new HashMap<>(); // what the process has given a name

    /**
     * @param services gives the port of a service, null when there is none of the name
     * @param ports gives a port that launchd has made for the process to receive from, null when there is none of the name
     */
    public Launchd(Function<String, MachPort> services, Function<String, PortRight> ports) {
        this.services = services;
        this.ports = ports;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        switch (request.id) {
            case LOOK_UP_7: {
                PortRight service = findService(MachMessage.readString(request.getArguments(), SERVICE_NAME_SIZE));
                return service == null ? request.createReply((int) BOOTSTRAP_UNKNOWN_SERVICE) : request.createReply(service);
            }
            case CHECK_IN_7: {
                PortRight port = ports.apply(MachMessage.readString(request.getArguments(), SERVICE_NAME_SIZE));
                return port == null ? request.createReply((int) BOOTSTRAP_UNKNOWN_SERVICE) : request.createReply(port, 0, 0, 0, 0); // the uuid_t of the instance: it is the only one
            }
            case REGISTER_7:
                registered.put(MachMessage.readString(request.getArguments(), SERVICE_NAME_SIZE), request.getRight(0));
                return request.createReply(KERN_SUCCESS);
            case REQUEST:
            case REQUEST_WAITING: {
                Map<String, Object> arguments = XpcDictionary.parse(request);
                return answer(request, ((Long) arguments.get("routine")).intValue(), arguments);
            }
            default:
                if ((request.id & ~ROUTINE_MASK) != REQUEST_WAITING) {
                    throw new UnsupportedOperationException("Unknown message to launchd: " + request);
                }
                return answer(request, request.id & ROUTINE_MASK, XpcDictionary.parse(request));
        }
    }

    /**
     * @return a right for who asks, null when there is no service of the name
     */
    private PortRight findService(String name) {
        PortRight right = registered.get(name);
        if (right != null) {
            return right.port.copySend();
        }
        MachPort service = services.apply(name);
        return service == null ? null : service.makeSend();
    }

    private MachMessage answer(MachMessage request, int routine, Map<String, Object> arguments) {
        log.debug("handle request={}, routine={}, arguments={}", request, routine, arguments);
        Map<String, Object> reply = new HashMap<>();
        answer(routine, arguments, request.sender[3], reply);
        if (!request.reply.isValid()) {
            return null;
        }
        // Who has asked, so that libxpc can tell that it is the reply to its own request
        reply.put("req_pid", new Unsigned(request.sender[7]));
        reply.put("rec_execcnt", new Unsigned(request.sender[9]));
        return XpcDictionary.createMessage(XpcDictionary.Format.of(request), REPLY, request.reply, reply, SENDER);
    }

    /**
     * @param user the effective one of who asks
     */
    private void answer(int routine, Map<String, Object> arguments, int user, Map<String, Object> reply) {
        switch (routine) {
            case LOOK_UP:
            case CONNECT: {
                PortRight service = findService((String) arguments.get("name"));
                if (service == null) {
                    reply.put("error", routine == LOOK_UP ? BOOTSTRAP_UNKNOWN_SERVICE : UNKNOWN_SERVICE);
                } else {
                    reply.put("port", service);
                }
                break;
            }
            case REGISTER:
                registered.put((String) arguments.get("name"), (PortRight) arguments.get("port"));
                break;
            case CHECK_IN: // none is made for the process, which registers one of its own then
                reply.put("error", BOOTSTRAP_UNKNOWN_SERVICE);
                break;
            case COPY_BOOTSTRAP: {
                ByteBuffer creator = MachMessage.allocate(32); // audit_token_t
                Arrays.stream(SENDER).skip(2).forEach(creator::putInt);
                reply.put("bootstrap", Collections.emptyMap());
                reply.put("creator", creator.array());
                break;
            }
            case SWAP: {
                int key = ((Long) arguments.get("outgsk")).intValue();
                if (arguments.get("get") == Boolean.TRUE && key == MANAGER_NAME) {
                    reply.put("out", "Background"); // that of a session without a window server
                } else if (arguments.get("get") == Boolean.TRUE && key == MANAGER_USER) {
                    reply.put("out", (long) user);
                } else {
                    throw new UnsupportedOperationException("Unknown request for launchd: " + arguments);
                }
                break;
            }
            case USER_SESSIONS:
                reply.put("enabled", false);
                break;
            case ENTER_DOMAIN:
            case GET_SERVICES:
                break;
            case BOOTSTRAP:
                if (!((Map<?, ?>) arguments.get("paths")).isEmpty()) {
                    log.info("No service is started from {}", arguments.get("paths"));
                }
                break;
            default:
                log.warn("launchd fails for the unknown routine {}: {}", routine, arguments);
                reply.put("error", UNKNOWN_ROUTINE);
                break;
        }
    }

}
