package com.github.unidbg.ios.mach;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * A daemon that talks XPC. A client gives it the receive right of a new port in its first message, and sends what it asks
 * there.
 */
public abstract class XpcService implements MachService {

    private static final int CHECK_IN = 0x77303074; // w00t
    private static final int CHECK_IN_WITH_INFO = 0x77494e74; // wINt, since iOS 27 of BoardServices, with a dictionary: a prefix for logs and more
    private static final int REQUEST = 0x10000000;
    private static final int REPLY = 0x20000000;
    private static final int NOTIFICATION = 0x30000000;
    static final int REQUEST_WAITING = 0x40000000; // since iOS 13 one of xpc_connection_send_message_with_reply_sync

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id != CHECK_IN && request.id != CHECK_IN_WITH_INFO) {
            throw new UnsupportedOperationException("Unknown first message of a connection: " + request);
        }
        request.getRight(0).port.setService(new Connection(request.getRight(1)));
        return null;
    }

    /**
     * @param request the values are byte[], Boolean, Double, List, Long, Map, PortRight and String
     * @return the reply, with values of the same kinds; null for no answer
     */
    protected abstract Map<String, Object> answer(Map<String, Object> request);

    /**
     * @param request one that has been answered
     * @return what the client is told next without having asked for it
     */
    protected List<Map<String, Object>> createEvents(Map<String, Object> request) {
        return Collections.emptyList();
    }

    /**
     * @param event one of {@link #createEvents}
     * @return whether the client answers it
     */
    protected boolean isAnswered(Map<String, Object> event) {
        return false;
    }

    /**
     * @param event one that is answered
     */
    protected void handleAnswer(Map<String, Object> event, Map<String, Object> answer) {
    }

    /**
     * @param notification which has no answer
     */
    protected void handleNotification(Map<String, Object> notification) {
        throw new UnsupportedOperationException("Unknown notification for " + getClass().getSimpleName() + ": " + notification);
    }

    private class Connection implements MachService {

        private final PortRight client; // where events for it go

        Connection(PortRight client) {
            this.client = client;
        }

        @Override
        public MachMessage handle(MachMessage request) {
            if (request.id == NOTIFICATION) {
                handleNotification(XpcDictionary.parse(request));
                return null;
            }
            if (request.id != REQUEST && request.id != REQUEST_WAITING) {
                throw new UnsupportedOperationException("Unknown message of a connection: " + request);
            }
            XpcDictionary.Format format = XpcDictionary.Format.of(request);
            Map<String, Object> dictionary = XpcDictionary.parse(request), reply = answer(dictionary);
            createEvents(dictionary).forEach(event -> send(format, event));
            if (reply != null) {
                return XpcDictionary.createMessage(format, REPLY, request.reply, reply, MachMessage.KERNEL_SENDER);
            }
            request.reply.release(); // which tells a client that waits
            return null;
        }

        private void send(XpcDictionary.Format format, Map<String, Object> event) {
            PortRight reply = isAnswered(event) ? new MachPort("reply", answer -> {
                handleAnswer(event, XpcDictionary.parse(answer));
                return null;
            }).makeSendOnce() : PortRight.NONE;
            client.port.send(XpcDictionary.createMessage(format, REQUEST, client.port.copySend(), reply, event, MachMessage.KERNEL_SENDER));
        }

        @Override
        public void close() {
            client.release();
        }
    }

}
