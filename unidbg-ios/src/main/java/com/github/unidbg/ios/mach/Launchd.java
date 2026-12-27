package com.github.unidbg.ios.mach;

import com.github.unidbg.ios.mach.XpcDictionary.Unsigned;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * What the bootstrap port leads to. Since iOS 8 libxpc sends launchd dictionaries, which have the numbers of a subsystem and of
 * a routine. Up to iOS 7 they are mig routines, of which there is only the one for bootstrap_look_up.
 */
public final class Launchd implements MachService {

    private static final Logger log = LoggerFactory.getLogger(Launchd.class);

    private static final int LOOK_UP_7 = 404; // job_mig_look_up2

    private static final int REQUEST = 0x10000000;
    private static final int REPLY = 0x20000000;

    private static final int SERVICE_NAME_SIZE = 128;

    /**
     * What the trailer of its messages tells: it is the process 1, which libxpc makes sure of.
     */
    private static final int[] SENDER = {0, 0, -1, 0, 0, 0, 0, 1, 0, 1};

    /**
     * Of the subsystem and the routine.
     */
    private static final int LOOK_UP = 5000 + 207; // for bootstrap_look_up
    private static final int BOOTSTRAP = 3000 + 800; // with the services at some paths
    private static final int ENTER_DOMAIN = 3000 + 802; // the libraries and the environment that the process has started with
    private static final int GET_SERVICES = 3000 + 803; // which are those of the process alone
    private static final int CONNECT = 3000 + 804; // for a connection

    /**
     * What launchd fails with.
     */
    private static final long UNKNOWN_ROUTINE = 33;
    private static final long UNKNOWN_SERVICE = 3;
    private static final long BOOTSTRAP_UNKNOWN_SERVICE = 1102;

    private final Function<String, MachPort> services;

    /**
     * @param services gives the port of a service, null when there is none of the name
     */
    public Launchd(Function<String, MachPort> services) {
        this.services = services;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        switch (request.id) {
            case LOOK_UP_7: {
                MachPort service = services.apply(MachMessage.readString(request.getArguments(), SERVICE_NAME_SIZE));
                return service == null ? request.createReply((int) BOOTSTRAP_UNKNOWN_SERVICE) : request.createReply(service.makeSend());
            }
            case REQUEST:
                return answer(request);
            default:
                throw new UnsupportedOperationException("Unknown message to launchd: " + request);
        }
    }

    private MachMessage answer(MachMessage request) {
        Map<String, Object> arguments = XpcDictionary.parse(request.body);
        log.debug("handle request={}, arguments={}", request, arguments);
        Map<String, Object> reply = new HashMap<>();
        answer(arguments, reply);
        if (!request.reply.isValid()) {
            return null;
        }
        // Who has asked, so that libxpc can tell that it is the reply to its own request
        reply.put("req_pid", new Unsigned(request.sender[7]));
        reply.put("rec_execcnt", new Unsigned(request.sender[9]));
        return XpcDictionary.createMessage(XpcDictionary.Format.of(request.body), REPLY, request.reply, reply, SENDER);
    }

    private void answer(Map<String, Object> arguments, Map<String, Object> reply) {
        long routine = (Long) arguments.get("subsystem") * 1000 + (Long) arguments.get("routine");
        switch ((int) routine) {
            case LOOK_UP:
            case CONNECT: {
                MachPort service = services.apply((String) arguments.get("name"));
                if (service == null) {
                    reply.put("error", routine == LOOK_UP ? BOOTSTRAP_UNKNOWN_SERVICE : UNKNOWN_SERVICE);
                } else {
                    reply.put("port", service.makeSend());
                }
                break;
            }
            case ENTER_DOMAIN:
            case GET_SERVICES:
                break;
            case BOOTSTRAP:
                if (!((Map<?, ?>) arguments.get("paths")).isEmpty()) {
                    log.info("No service is started from {}", arguments.get("paths"));
                }
                break;
            default:
                log.warn("launchd fails for an unknown routine: {}", arguments);
                reply.put("error", UNKNOWN_ROUTINE);
                break;
        }
    }

}
