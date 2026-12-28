package com.github.unidbg.ios.mach;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A daemon as BoardServices sees it since iOS 13: it has one connection to it, on which the client opens a channel for each of
 * its services. A message names the method to call, and has the arguments under their number.
 */
abstract class BoardServer extends XpcService {

    static final String MESSAGE = "bsxpc", CONNECT = "connect";
    private static final String ACTIVATE = "activate"; // since iOS 27 each side tells the other that it is ready
    private static final String INVALIDATE = "invalidate", CONTEXT = "bsxpc_context";
    private static final String BATCH = "bsxpc_BATCH"; // since iOS 18, of messages that follow each other closely
    static final String CHANNEL = "bsxpc_CID", METHOD = "bsxpc_SEL";
    static final String FIRST = "1", SECOND = "2", THIRD = "3", FOURTH = "4";

    /** A service for messages with a number instead of a method, each channel of which is for one facility. */
    private static final String FACILITY = "fbs_facilityID";

    private final Map<Object, String> channels = new HashMap<>();

    /**
     * @return the service or the facility that the channel of the message is for
     */
    final String getService(Map<String, Object> message) {
        return channels.get(message.get(CHANNEL));
    }

    @Override
    @SuppressWarnings("unchecked")
    protected final Map<String, Object> answer(Map<String, Object> request) {
        if (CONNECT.equals(request.get(MESSAGE))) {
            if (request.containsKey(CHANNEL)) {
                channels.put(request.get(CHANNEL), readService(request));
            }
            return Collections.emptyMap();
        }
        if (ACTIVATE.equals(request.get(MESSAGE))) {
            return null;
        }
        if (INVALIDATE.equals(request.get(MESSAGE))) {
            channels.remove(request.get(CHANNEL));
            return null;
        }
        return request.containsKey(BATCH) ? callAll((List<Map<String, Object>>) request.get(BATCH)) : call(request);
    }

    /**
     * @return that of the last one, as the completions of all messages get the same
     */
    private Map<String, Object> callAll(List<Map<String, Object>> messages) {
        Map<String, Object> answer = null;
        for (Map<String, Object> message : messages) {
            answer = call(message);
        }
        return answer;
    }

    @Override
    protected final List<Map<String, Object>> createEvents(Map<String, Object> request) {
        return ACTIVATE.equals(request.get(MESSAGE)) ? Collections.singletonList(Collections.singletonMap(MESSAGE, ACTIVATE)) : createCalls(request);
    }

    /**
     * @param request one that has been answered
     * @return messages with methods of the client to call then, which it answers
     */
    List<Map<String, Object>> createCalls(Map<String, Object> request) {
        return Collections.emptyList();
    }

    @Override
    protected final boolean isAnswered(Map<String, Object> event) {
        return event.containsKey(METHOD);
    }

    private static String readService(Map<String, Object> connect) {
        Map<?, ?> message = (Map<?, ?>) ((Map<?, ?>) connect.get(CONTEXT)).get("message");
        Map<?, ?> context = (Map<?, ?>) message.get("clientContext"); // since iOS 27 only when the client gives one
        return (String) (context != null && context.containsKey(FACILITY) ? context.get(FACILITY) : message.get("s"));
    }

    /**
     * @return the arguments for the completion, null for a method without one
     */
    abstract Map<String, Object> call(Map<String, Object> request);

}
