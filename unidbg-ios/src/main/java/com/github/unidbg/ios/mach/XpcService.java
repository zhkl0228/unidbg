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
     * @return the reply, with values of the same kinds
     */
    protected abstract Map<String, Object> answer(Map<String, Object> request);

    private class Connection implements MachService {

        private final PortRight client; // where events for it would go

        Connection(PortRight client) {
            this.client = client;
        }

        @Override
        public MachMessage handle(MachMessage request) {
            if (request.id != REQUEST) {
                throw new UnsupportedOperationException("Unknown message of a connection: " + request);
            }
            Map<String, Object> reply = answer(XpcDictionary.parse(request.body));
            return request.reply.isValid() ? new MachMessage(REPLY, request.reply, XpcDictionary.serialize(reply)) : null;
        }

        @Override
        public void close() {
            client.release();
        }
    }

}
