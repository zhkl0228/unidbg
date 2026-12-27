package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * notifyd, for the one process that there is: it tells whoever has registered for a name that this was posted, and keeps a
 * number for each name. The requests are those of notify_ipc.defs. The library asks in the first place for the version of
 * them, as the state of com.apple.system.notify.ipc_version. That is 0 here as for any other name, so that it sends none of the
 * later ones, for which it makes the ids of the registrations itself.
 */
public final class NotificationCenter implements MachService {

    private static final Logger log = LoggerFactory.getLogger(NotificationCenter.class);

    public static final String SERVICE_NAME = "com.apple.system.notification_center";

    private static final int FIRST_ID = 78945668;

    private static final int POST = FIRST_ID;
    private static final int REGISTER_PLAIN = FIRST_ID + 1;
    private static final int REGISTER_CHECK = FIRST_ID + 2;
    private static final int REGISTER_MACH_PORT = FIRST_ID + 5;
    private static final int CANCEL = FIRST_ID + 11;
    private static final int CHECK = FIRST_ID + 12;
    private static final int GET_STATE = FIRST_ID + 13;
    private static final int SET_STATE = FIRST_ID + 14;
    private static final int MONITOR_FILE = FIRST_ID + 17;
    private static final int SUSPEND = FIRST_ID + 18;
    private static final int RESUME = FIRST_ID + 19;

    private static final int NOTIFY_STATUS_OK = 0;
    private static final int NOTIFY_STATUS_INVALID_TOKEN = 2;

    private static final int NO_SHARED_MEMORY = -1; // so that it asks here whether a name was posted

    private static class Name {
        final String text;
        final Map<Integer, Registration> registrations = new LinkedHashMap<>(); // by the id
        int posts = 1; // so that the first check tells of a change
        long state;
        Name(String text) {
            this.text = text;
        }
    }

    private static class Registration {
        final Name name;
        final MachPort port; // null for one that asks
        final int token; // the id of the messages
        int checkedPosts;
        int suspensions;
        boolean pending;
        Registration(Name name, MachPort port, int token) {
            this.name = name;
            this.port = port;
            this.token = token;
        }
        void notifyPost() {
            if (suspensions > 0) {
                pending = true;
            } else if (port != null && port.isActive()) {
                port.send(new MachMessage(token, port.copySend(), new byte[0]));
            }
        }
    }

    private final Map<String, Name> names = new HashMap<>(); // those with a registration
    private final Map<Integer, Registration> registrations = new HashMap<>();
    private int lastId;

    @Override
    public MachMessage handle(MachMessage request) {
        int first = request.getArgument(0);
        switch (request.id) {
            case POST:
                post(request.getString(0));
                return request.createReply(Mach.KERN_SUCCESS, NOTIFY_STATUS_OK);
            case REGISTER_PLAIN:
                return request.createReply(Mach.KERN_SUCCESS, register(request.getString(0), null, 0), NOTIFY_STATUS_OK);
            case REGISTER_CHECK:
                return request.createReply(Mach.KERN_SUCCESS, NO_SHARED_MEMORY, NO_SHARED_MEMORY, register(request.getString(0), null, 0), NOTIFY_STATUS_OK);
            case REGISTER_MACH_PORT:
                return request.createReply(Mach.KERN_SUCCESS, register(request.getString(0), request.getPort(1), request.getArgument(1)), NOTIFY_STATUS_OK);
        }
        Registration registration = registrations.get(first);
        int status = registration == null ? NOTIFY_STATUS_INVALID_TOKEN : NOTIFY_STATUS_OK;
        switch (request.id) {
            case CANCEL:
                if (registration != null) {
                    cancel(first);
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case CHECK: {
                int changed = 0;
                if (registration != null && registration.checkedPosts != registration.name.posts) {
                    registration.checkedPosts = registration.name.posts;
                    changed = 1;
                }
                return request.createReply(Mach.KERN_SUCCESS, changed, status);
            }
            case GET_STATE: {
                long state = registration == null ? 0 : registration.name.state;
                return request.createReply(Mach.KERN_SUCCESS, (int) state, (int) (state >>> 32), status);
            }
            case SET_STATE:
                if (registration != null) {
                    registration.name.state = request.getArgument(1) & 0xffffffffL | (long) request.getArgument(2) << 32;
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case MONITOR_FILE: // of tzset, for the one with the time zone
                if (registration != null) {
                    log.debug("The name {} is not posted when the file {} changes", registration.name.text, request.getString(0));
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case SUSPEND:
                if (registration != null) {
                    registration.suspensions++;
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case RESUME:
                if (registration != null && registration.suspensions > 0 && --registration.suspensions == 0 && registration.pending) {
                    registration.pending = false;
                    registration.notifyPost();
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            default:
                throw new UnsupportedOperationException("Unknown request for notifyd: " + request);
        }
    }

    private int register(String text, MachPort port, int token) {
        Name name = names.computeIfAbsent(text, Name::new);
        Registration registration = new Registration(name, port, token);
        name.registrations.put(++lastId, registration);
        registrations.put(lastId, registration);
        log.debug("register name={}, port={}, token={}, id={}", text, port, token, lastId);
        return lastId;
    }

    private void cancel(int id) {
        Registration registration = registrations.remove(id);
        log.debug("cancel id={}, name={}", id, registration.name.text);
        registration.name.registrations.remove(id);
        if (registration.name.registrations.isEmpty()) {
            names.remove(registration.name.text);
        }
        if (registration.port != null) {
            registration.port.releaseSend();
        }
    }

    private void post(String text) {
        Name name = names.get(text);
        log.debug("post name={}, registrations={}", text, name == null ? 0 : name.registrations.size());
        if (name != null) {
            name.posts++;
            name.registrations.values().forEach(Registration::notifyPost);
        }
    }

}
