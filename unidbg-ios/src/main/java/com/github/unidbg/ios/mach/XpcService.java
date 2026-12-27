package com.github.unidbg.ios.mach;

import java.util.Map;

/**
 * A daemon that talks XPC. A client gives it the receive right of a new port in its first message, and sends what it asks
 * there.
 */
public abstract class XpcService implements MachService {

    private static final int CHECK_IN = 0x77303074; // w00t
    private static final int REQUEST = 0x10000000;
    private static final int REPLY = 0x20000000;

    @Override
    public final MachMessage handle(MachMessage request) {
        if (request.id != CHECK_IN) {
            throw new UnsupportedOperationException("Unknown first message of a connection: " + request);
        }
        request.getRight(0).port.setService(new Connection(request.getRight(1)));
        return null;
    }

    /**
     * @param request the values are byte[], Boolean, Double, List, Long, Map and String
     * @return the reply, with values of the same kinds; null for a request that wants none
     */
    protected abstract Map<String, Object> answer(Map<String, Object> request);

    /**
     * @param request one that has been answered
     * @return what the client is told next without having asked for it, null for nothing
     */
    protected Map<String, Object> createEvent(Map<String, Object> request) {
        return null;
    }

    private class Connection implements MachService {

        private final PortRight client; // where events for it go

        Connection(PortRight client) {
            this.client = client;
        }

        @Override
        public MachMessage handle(MachMessage request) {
            if (request.id != REQUEST) {
                throw new UnsupportedOperationException("Unknown message of a connection: " + request);
            }
            XpcDictionary.Format format = XpcDictionary.Format.of(request.body);
            Map<String, Object> dictionary = XpcDictionary.parse(request.body), reply = answer(dictionary), event = createEvent(dictionary);
            if (event != null) {
                client.port.send(XpcDictionary.createMessage(format, REQUEST, client.port.copySend(), event, MachMessage.KERNEL_SENDER));
            }
            return request.reply.isValid() ? XpcDictionary.createMessage(format, REPLY, request.reply, reply, MachMessage.KERNEL_SENDER) : null;
        }

        @Override
        public void close() {
            client.release();
        }
    }

}
