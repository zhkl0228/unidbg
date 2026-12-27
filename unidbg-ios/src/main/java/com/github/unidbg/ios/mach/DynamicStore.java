package com.github.unidbg.ios.mach;

import com.dd.plist.BinaryPropertyListWriter;
import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.NSString;
import com.dd.plist.PropertyListParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * The store of configd, which SCDynamicStore reads: what holds for the network and the system now, by keys as
 * State:/Network/Global/IPv4. The requests are those of config.defs.
 */
public final class DynamicStore implements MachService {

    private static final Logger log = LoggerFactory.getLogger(DynamicStore.class);

    public static final String SERVICE_NAME = "com.apple.SystemConfiguration.configd";

    private static final int OPEN = 20000;
    private static final int LIST = 20008;
    private static final int ADD = 20009;
    private static final int GET = 20010;
    private static final int SET = 20011;
    private static final int REMOVE = 20012;
    private static final int ADD_TEMPORARY = 20014;
    private static final int NOTIFY = 20015;
    private static final int GET_MULTIPLE = 20016;
    private static final int SET_MULTIPLE = 20017;
    private static final int GET_CHANGES = 20020;
    private static final int NOTIFY_VIA_PORT = 20021;
    private static final int NOTIFY_CANCEL = 20024;
    private static final int SET_NOTIFICATION_KEYS = 20025;

    private static final int kSCStatusOK = 0;
    private static final int kSCStatusFailed = 1001;
    private static final int kSCStatusInvalidArgument = 1002;
    private static final int kSCStatusNoKey = 1004;
    private static final int kSCStatusKeyExists = 1005;

    private static final String USE_SESSION_KEYS = "UseSessionKeys"; // what the session adds goes with it

    private final Map<String, byte[]> values = new LinkedHashMap<>(); // property lists
    private final List<Session> sessions = new ArrayList<>();
    private final Session withoutSession = new Session(false); // for the requests of a process that gives no store

    /**
     * Sets a value, and tells the process if it watches the key.
     *
     * @param value what {@link NSObject#fromJavaObject(Object)} takes
     */
    public void set(String key, Object value) {
        put(key, serialize(NSObject.fromJavaObject(value)));
        sendNotifications();
    }

    /**
     * Removes a value, and tells the process if it watches the key.
     */
    public void remove(String key) {
        if (values.remove(key) != null) {
            onChange(key);
            sendNotifications();
        }
    }

    /**
     * @return null when there is none
     */
    public NSObject get(String key) {
        byte[] value = values.get(key);
        return value == null ? null : parse(value);
    }

    private void put(String key, byte[] value) {
        values.put(key, value);
        onChange(key);
    }

    private void onChange(String key) {
        for (Session session : sessions) {
            if (session.watchedKeys.contains(key) || session.watchedPatterns.stream().anyMatch(pattern -> pattern.matcher(key).find())) {
                session.changedKeys.add(key);
                session.changed = true;
            }
        }
    }

    private void sendNotifications() {
        sessions.forEach(Session::sendNotification);
    }

    private static byte[] serialize(NSObject value) {
        try {
            return BinaryPropertyListWriter.writeToArray(value);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static NSObject parse(byte[] value) {
        try {
            return PropertyListParser.parse(value);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static NSArray toArray(Set<String> keys) {
        return new NSArray(keys.stream().map(NSString::new).toArray(NSObject[]::new));
    }

    /**
     * @param value a serialized array of strings, empty for none
     */
    private static List<String> getStrings(byte[] value) {
        List<String> strings = new ArrayList<>();
        if (value.length > 0) {
            for (NSObject element : ((NSArray) parse(value)).getArray()) {
                strings.add(element.toString());
            }
        }
        return strings;
    }

    /**
     * @throws PatternSyntaxException for an invalid one
     */
    private static Pattern compile(String pattern) {
        return Pattern.compile("^" + pattern + "$");
    }

    private Set<String> findKeys(String pattern) {
        Pattern compiled = compile(pattern);
        Set<String> keys = new LinkedHashSet<>();
        values.keySet().stream().filter(key -> compiled.matcher(key).find()).forEach(keys::add);
        return keys;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id != OPEN) {
            return withoutSession.handle(request);
        }
        byte[] options = request.getMemory(1);
        Session session = new Session(options.length > 0 && ((NSDictionary) parse(options)).containsKey(USE_SESSION_KEYS));
        sessions.add(session);
        log.debug("open name={}, session={}", request.getString(0), session);
        return request.createReply(new MachPort(SERVICE_NAME + " session", session).makeSend(), kSCStatusOK);
    }

    /**
     * What an SCDynamicStoreRef has.
     */
    private class Session implements MachService {

        private final boolean temporary;
        private final Set<String> temporaryKeys = new HashSet<>();

        private final List<String> watchedKeys = new ArrayList<>();
        private final List<Pattern> watchedPatterns = new ArrayList<>();
        private final Set<String> changedKeys = new LinkedHashSet<>(); // that it has not asked for yet
        private boolean changed; // since the last notification
        private PortRight notifyPort = PortRight.NONE;
        private int notifyId;

        Session(boolean temporary) {
            this.temporary = temporary;
        }

        @Override
        public MachMessage handle(MachMessage request) {
            log.debug("handle session={}, request={}", this, request);
            MachMessage reply = answer(request);
            sendNotifications();
            return reply;
        }

        private MachMessage answer(MachMessage request) {
            switch (request.id) {
                case LIST: {
                    if (request.getArgument(1) != 1) {
                        throw new UnsupportedOperationException("List of keys that is not by a pattern: " + request);
                    }
                    try {
                        return replyContent(request, serialize(toArray(findKeys(request.getString(0)))), kSCStatusOK);
                    } catch (PatternSyntaxException e) {
                        return replyContent(request, new byte[0], kSCStatusFailed);
                    }
                }
                case GET: {
                    byte[] value = values.get(request.getString(0));
                    return value == null ? replyContent(request, new byte[0], 0, kSCStatusNoKey) : replyContent(request, value, 0, kSCStatusOK);
                }
                case ADD:
                case ADD_TEMPORARY: {
                    String key = request.getString(0);
                    if (values.containsKey(key)) {
                        return replyStatus(request, 0, kSCStatusKeyExists);
                    }
                    setValue(key, request.getMemory(1), temporary || request.id == ADD_TEMPORARY);
                    return replyStatus(request, 0, kSCStatusOK);
                }
                case SET:
                    setValue(request.getString(0), request.getMemory(1), temporary);
                    return replyStatus(request, 0, kSCStatusOK);
                case REMOVE:
                    return replyStatus(request, removeValue(request.getString(0)) ? kSCStatusOK : kSCStatusNoKey);
                case NOTIFY:
                    onChange(request.getString(0));
                    return replyStatus(request, kSCStatusOK);
                case GET_MULTIPLE:
                    return replyContent(request, serialize(getValues(getStrings(request.getMemory(0)), getStrings(request.getMemory(1)))), kSCStatusOK);
                case SET_MULTIPLE:
                    getStrings(request.getMemory(1)).forEach(this::removeValue);
                    if (request.getMemory(0).length > 0) {
                        ((NSDictionary) parse(request.getMemory(0))).forEach((key, value) -> setValue(key, ((NSData) value).bytes(), temporary));
                    }
                    getStrings(request.getMemory(2)).forEach(DynamicStore.this::onChange);
                    return replyStatus(request, kSCStatusOK);
                case SET_NOTIFICATION_KEYS:
                    return replyStatus(request, watch(getStrings(request.getMemory(0)), getStrings(request.getMemory(1))));
                case GET_CHANGES: {
                    byte[] changes = serialize(toArray(changedKeys));
                    changedKeys.clear();
                    return replyContent(request, changes, kSCStatusOK);
                }
                case NOTIFY_VIA_PORT:
                    notifyPort.release();
                    notifyPort = request.getRight(0);
                    notifyId = request.getArgument(0);
                    changed = !changedKeys.isEmpty();
                    return replyStatus(request, kSCStatusOK);
                case NOTIFY_CANCEL:
                    cancelNotification();
                    return replyStatus(request, kSCStatusOK);
                default:
                    throw new UnsupportedOperationException("Unknown request for configd: " + request);
            }
        }

        private MachMessage replyStatus(MachMessage request, int... values) {
            return request.createReply(Mach.KERN_SUCCESS, values);
        }

        private void setValue(String key, byte[] value, boolean temporary) {
            if (temporary) {
                temporaryKeys.add(key);
            }
            put(key, value);
        }

        private boolean removeValue(String key) {
            boolean removed = values.remove(key) != null;
            if (removed) {
                temporaryKeys.remove(key);
                onChange(key);
            }
            return removed;
        }

        private NSDictionary getValues(List<String> keys, List<String> patterns) {
            Set<String> all = new LinkedHashSet<>(keys);
            patterns.forEach(pattern -> all.addAll(findKeys(pattern)));
            all.retainAll(values.keySet());
            NSDictionary found = new NSDictionary();
            all.forEach(key -> found.put(key, new NSData(values.get(key))));
            return found;
        }

        /**
         * @return a kSCStatus*
         */
        private int watch(List<String> keys, List<String> patterns) {
            watchedKeys.clear();
            watchedPatterns.clear();
            try {
                patterns.forEach(pattern -> watchedPatterns.add(compile(pattern)));
            } catch (PatternSyntaxException e) {
                watchedPatterns.clear();
                return kSCStatusInvalidArgument;
            }
            watchedKeys.addAll(keys);
            return kSCStatusOK;
        }

        /**
         * A message that has only a header. The port has room for one, and the process asks what has changed after it.
         */
        void sendNotification() {
            if (changed && notifyPort.isValid()) {
                changed = false;
                if (notifyPort.port.isActive() && !notifyPort.port.isFull()) {
                    notifyPort.port.send(new MachMessage(notifyId, notifyPort.port.copySend(), new byte[0]));
                }
            }
        }

        private void cancelNotification() {
            notifyPort.release();
            notifyPort = PortRight.NONE;
        }

        @Override
        public void close() {
            log.debug("close session={}", this);
            sessions.remove(this);
            cancelNotification();
            new ArrayList<>(temporaryKeys).forEach(this::removeValue);
            sendNotifications();
        }

        @Override
        public String toString() {
            return "Session@" + Integer.toHexString(hashCode());
        }
    }

    /**
     * @param values what is behind the size of the content
     */
    private static MachMessage replyContent(MachMessage request, byte[] content, int... values) {
        int[] all = new int[values.length + 1];
        all[0] = content.length;
        System.arraycopy(values, 0, all, 1, values.length);
        return request.createReply(new byte[][]{content}, all);
    }

}
