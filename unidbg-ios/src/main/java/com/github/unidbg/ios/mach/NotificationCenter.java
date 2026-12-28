package com.github.unidbg.ios.mach;

import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.ToLongFunction;

/**
 * notifyd, for the one process that there is: it tells whoever has registered for a name that this was posted, and keeps a
 * number for each name. The requests are those of notify_ipc.defs. The library of iOS 7 asks in the first place for the version
 * of them, as the state of com.apple.system.notify.ipc_version. That is 0 here as for any other name, so that it sends none of
 * the later ones: with those the library makes the ids of the registrations itself, and most of them have no reply. The library
 * of iOS 11 gets the version that it wants, and sends both. That of iOS 12 knows only the later ones, which have other numbers,
 * with the names among the arguments and not in memory of their own.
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

    private static final int LATER_FIRST_ID = 78945000; // of iOS 12
    private static final int LATER_ID_OFFSET = 683; // from there to the same one of iOS 11
    private static final int LATER_ID = FIRST_ID + 23; // the first of them in iOS 11
    private static final int LATER_FIRST_ID_15 = 1000; // of iOS 15

    private static final int LATER_CHECK = LATER_FIRST_ID + 2;
    private static final int LATER_SUSPEND = LATER_FIRST_ID + 4;
    private static final int LATER_RESUME = LATER_FIRST_ID + 5;
    private static final int LATER_POST_2 = LATER_FIRST_ID + 8;
    private static final int LATER_POST_3 = LATER_FIRST_ID + 9;
    private static final int LATER_POST_4 = LATER_FIRST_ID + 10;
    private static final int LATER_REGISTER_PLAIN_2 = LATER_FIRST_ID + 11;
    private static final int LATER_REGISTER_CHECK_2 = LATER_FIRST_ID + 12;
    private static final int LATER_REGISTER_MACH_PORT_2 = LATER_FIRST_ID + 15;
    private static final int LATER_CANCEL_2 = LATER_FIRST_ID + 16;
    private static final int LATER_GET_STATE_2 = LATER_FIRST_ID + 17;
    private static final int LATER_GET_STATE_3 = LATER_FIRST_ID + 18;
    private static final int LATER_SET_STATE_2 = LATER_FIRST_ID + 19;
    private static final int LATER_SET_STATE_3 = LATER_FIRST_ID + 20;
    private static final int LATER_MONITOR_FILE_2 = LATER_FIRST_ID + 21;
    private static final int LATER_CHECK_IN = LATER_FIRST_ID + 23;
    private static final int LATER_GENERATE_COMMON_PORT = LATER_FIRST_ID + 25; // these three came with iOS 14
    private static final int LATER_REGISTER_COMMON_PORT = LATER_FIRST_ID + 26;
    private static final int LATER_REGISTER_MACH_PORT_3 = LATER_FIRST_ID + 27;

    private static final int IPC_VERSION = 3;

    /**
     * Of notifyd, which the library wants to know when it exits.
     */
    public static final int PID = 40;

    /**
     * The state of com.apple.system.notify.ipc_version for a library that is to send the later requests as well.
     */
    public static final long VERSION_STATE = (long) PID << 32 | IPC_VERSION;

    private static final int NOTIFY_STATUS_OK = 0;
    private static final int NOTIFY_STATUS_INVALID_NAME = 1;
    private static final int NOTIFY_STATUS_INVALID_TOKEN = 2;
    private static final int NOTIFY_STATUS_FAILED = 1000000;

    private static final int NO_SHARED_MEMORY = -1; // so that it asks here whether a name was posted

    private static class Name {
        final String text;
        final long id; // which the library may use in place of the text
        final Map<Integer, Registration> registrations = new LinkedHashMap<>(); // by the id
        int posts = 1; // so that the first check tells of a change
        long state;
        Name(String text, long id, long state) {
            this.text = text;
            this.id = id;
            this.state = state;
        }
    }

    private final ToLongFunction<String> firstStates;

    /**
     * @param firstStates the number of a name that no program has set yet
     */
    public NotificationCenter(ToLongFunction<String> firstStates) {
        this.firstStates = firstStates;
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
        /**
         * @return whether the name was posted since the last time
         */
        boolean check() {
            boolean changed = checkedPosts != name.posts;
            checkedPosts = name.posts;
            return changed;
        }
        void resume() {
            if (suspensions > 0 && --suspensions == 0 && pending) {
                pending = false;
                notifyPost();
            }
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
    private long lastNameId;
    private MachPort commonPort; // of all the registrations that want no port of their own

    @Override
    public MachMessage handle(MachMessage request) {
        int id = getId(request);
        switch (id) { // those without arguments
            case LATER_CHECK_IN:
                return request.createReply(Mach.KERN_SUCCESS, IPC_VERSION, PID, NOTIFY_STATUS_OK);
            case LATER_GENERATE_COMMON_PORT:
                commonPort = new MachPort();
                commonPort.makeSend(); // which stays here
                return request.createReply(new PortRight(commonPort, Mach.MACH_MSG_TYPE_MOVE_RECEIVE), NOTIFY_STATUS_OK);
        }
        return id < FIRST_ID ? handleLater(request, id, request.getArguments()) : handleFirst(request);
    }

    /**
     * @return the one that it has in iOS 12, if it is of the later ones
     */
    private static int getId(MachMessage request) {
        if (request.id < LATER_FIRST_ID) {
            return request.id - LATER_FIRST_ID_15 + LATER_FIRST_ID;
        }
        return request.id < LATER_ID ? request.id : request.id - LATER_ID_OFFSET;
    }

    private static String readName(MachMessage request, ByteBuffer arguments) {
        if (request.id < FIRST_ID) {
            return MachMessage.readString(arguments);
        }
        arguments.getInt(); // the length
        return request.getString(0);
    }

    /**
     * @param id that it has in iOS 12
     */
    private MachMessage handleLater(MachMessage request, int id, ByteBuffer arguments) {
        switch (id) {
            case LATER_CHECK: {
                Registration registration = registrations.get(arguments.getInt());
                return request.createReply(Mach.KERN_SUCCESS, registration != null && registration.check() ? 1 : 0, getStatus(registration));
            }
            case LATER_SUSPEND: {
                Registration registration = registrations.get(arguments.getInt());
                if (registration != null) {
                    registration.suspensions++;
                }
                return request.createReply(Mach.KERN_SUCCESS, getStatus(registration));
            }
            case LATER_RESUME: {
                Registration registration = registrations.get(arguments.getInt());
                if (registration != null) {
                    registration.resume();
                }
                return request.createReply(Mach.KERN_SUCCESS, getStatus(registration));
            }
            case LATER_POST_2: {
                Name name = post(readName(request, arguments));
                return createNameReply(request, name, name == null ? NOTIFY_STATUS_INVALID_NAME : NOTIFY_STATUS_OK);
            }
            case LATER_POST_3: {
                Name name = findName(arguments.getLong());
                if (name != null) {
                    post(name.text);
                }
                return null;
            }
            case LATER_POST_4:
                post(readName(request, arguments));
                return null;
            case LATER_REGISTER_PLAIN_2:
                register(readName(request, arguments), arguments.getInt(), null, 0);
                return null;
            case LATER_REGISTER_CHECK_2: {
                String text = readName(request, arguments);
                register(text, arguments.getInt(), null, 0);
                return createNameReply(request, names.get(text), NOTIFY_STATUS_OK, NO_SHARED_MEMORY, NO_SHARED_MEMORY);
            }
            case LATER_REGISTER_MACH_PORT_2: {
                String text = readName(request, arguments);
                int token = arguments.getInt();
                register(text, token, request.getPort(request.id < FIRST_ID ? 0 : 1), token);
                return null;
            }
            case LATER_REGISTER_COMMON_PORT: {
                String text = readName(request, arguments);
                int token = arguments.getInt();
                register(text, token, commonPort.makeSend().port, token);
                return null;
            }
            case LATER_REGISTER_MACH_PORT_3: {
                String text = readName(request, arguments);
                int token = arguments.getInt();
                MachPort port = new MachPort();
                register(text, token, port.makeSend().port, token);
                return request.createReply(new PortRight(port, Mach.MACH_MSG_TYPE_MOVE_RECEIVE), NOTIFY_STATUS_OK);
            }
            case LATER_CANCEL_2: {
                int token = arguments.getInt();
                if (registrations.containsKey(token)) {
                    cancel(token);
                }
                return null;
            }
            case LATER_GET_STATE_2: {
                Name name = findName(arguments.getLong());
                long state = name == null ? 0 : name.state;
                return request.createReply(Mach.KERN_SUCCESS, (int) state, (int) (state >>> 32), name == null ? NOTIFY_STATUS_INVALID_NAME : NOTIFY_STATUS_OK);
            }
            case LATER_GET_STATE_3: {
                Registration registration = registrations.get(arguments.getInt());
                Name name = registration == null ? null : registration.name;
                long state = name == null ? 0 : name.state;
                return createNameReply(request, name, name == null ? NOTIFY_STATUS_FAILED : NOTIFY_STATUS_OK, (int) state, (int) (state >>> 32));
            }
            case LATER_SET_STATE_2: {
                Name name = findName(arguments.getLong());
                if (name != null) {
                    name.state = arguments.getLong();
                }
                return null;
            }
            case LATER_SET_STATE_3: {
                Registration registration = registrations.get(arguments.getInt());
                Name name = registration == null ? null : registration.name;
                if (name != null) {
                    name.state = arguments.getLong();
                }
                return createNameReply(request, name, name == null ? NOTIFY_STATUS_FAILED : NOTIFY_STATUS_OK);
            }
            case LATER_MONITOR_FILE_2: {
                Registration registration = registrations.get(arguments.getInt());
                if (registration != null) {
                    logMonitoredFile(registration, request.getString(0));
                }
                return null;
            }
            default:
                throw new UnsupportedOperationException("Unknown request for notifyd: " + request + ", body=" + Hex.encodeHexString(request.body));
        }
    }

    private static int getStatus(Registration registration) {
        return registration == null ? NOTIFY_STATUS_INVALID_TOKEN : NOTIFY_STATUS_OK;
    }

    /**
     * @param name   null for one that nobody has registered for
     * @param values what the reply has before the id of the name
     */
    private static MachMessage createNameReply(MachMessage request, Name name, int status, int... values) {
        long id = name == null ? -1 : name.id;
        int[] reply = Arrays.copyOf(values, values.length + 3);
        reply[values.length] = (int) id;
        reply[values.length + 1] = (int) (id >>> 32);
        reply[values.length + 2] = status;
        return request.createReply(Mach.KERN_SUCCESS, reply);
    }

    private Name findName(long id) {
        return names.values().stream().filter(name -> name.id == id).findFirst().orElse(null);
    }

    private static void logMonitoredFile(Registration registration, String path) { // of tzset, for the one with the time zone
        log.debug("The name {} is not posted when the file {} changes", registration.name.text, path);
    }

    private MachMessage handleFirst(MachMessage request) {
        int first = request.getArgument(0);
        switch (request.id) {
            case POST:
                post(request.getString(0));
                return request.createReply(Mach.KERN_SUCCESS, NOTIFY_STATUS_OK);
            case REGISTER_PLAIN:
                return request.createReply(Mach.KERN_SUCCESS, register(request.getString(0), ++lastId, null, 0), NOTIFY_STATUS_OK);
            case REGISTER_CHECK:
                return request.createReply(Mach.KERN_SUCCESS, NO_SHARED_MEMORY, NO_SHARED_MEMORY, register(request.getString(0), ++lastId, null, 0), NOTIFY_STATUS_OK);
            case REGISTER_MACH_PORT:
                return request.createReply(Mach.KERN_SUCCESS, register(request.getString(0), ++lastId, request.getPort(1), request.getArgument(1)), NOTIFY_STATUS_OK);
        }
        Registration registration = registrations.get(first);
        int status = getStatus(registration);
        switch (request.id) {
            case CANCEL:
                if (registration != null) {
                    cancel(first);
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case CHECK:
                return request.createReply(Mach.KERN_SUCCESS, registration != null && registration.check() ? 1 : 0, status);
            case GET_STATE: {
                long state = registration == null ? 0 : registration.name.state;
                return request.createReply(Mach.KERN_SUCCESS, (int) state, (int) (state >>> 32), status);
            }
            case SET_STATE:
                if (registration != null) {
                    registration.name.state = request.getArgument(1) & 0xffffffffL | (long) request.getArgument(2) << 32;
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case MONITOR_FILE:
                if (registration != null) {
                    logMonitoredFile(registration, request.getString(0));
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case SUSPEND:
                if (registration != null) {
                    registration.suspensions++;
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            case RESUME:
                if (registration != null) {
                    registration.resume();
                }
                return request.createReply(Mach.KERN_SUCCESS, status);
            default:
                throw new UnsupportedOperationException("Unknown request for notifyd: " + request);
        }
    }

    private int register(String text, int id, MachPort port, int token) {
        Name name = names.computeIfAbsent(text, key -> new Name(key, ++lastNameId, firstStates.applyAsLong(key)));
        Registration registration = new Registration(name, port, token);
        name.registrations.put(id, registration);
        registrations.put(id, registration);
        log.debug("register name={}, port={}, token={}, id={}", text, port, token, id);
        return id;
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

    /**
     * @return null when nobody has registered for the name
     */
    private Name post(String text) {
        Name name = names.get(text);
        log.debug("post name={}, registrations={}", text, name == null ? 0 : name.registrations.size());
        if (name != null) {
            name.posts++;
            name.registrations.values().forEach(Registration::notifyPost);
        }
        return name;
    }

}
