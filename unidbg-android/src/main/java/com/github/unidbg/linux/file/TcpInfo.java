package com.github.unidbg.linux.file;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * What TCP_INFO gives. Java only knows the state: the rest is what a connection has over which not much went yet.
 */
final class TcpInfo {

    static final int ESTABLISHED = 1, SYN_SENT = 2, FIN_WAIT2 = 5, CLOSE = 7, CLOSE_WAIT = 8, LISTEN = 10;

    private static final int SIZE = 104, SIZE_ANDROID_16 = 248;
    private static final int ANDROID_16 = 36;

    private static final int OPTIONS = 7; // timestamps, SACK and window scaling
    private static final int WINDOW_SCALES = 0x87;
    private static final int REORDERING = 3;
    private static final int WINDOW = 10;
    private static final int NO_THRESHOLD = Integer.MAX_VALUE;
    private static final int RECEIVE_SPACE = 65535;

    /**
     * @param local whether the connection stays on the device
     */
    static byte[] create(int state, boolean local, int sdk) {
        ByteBuffer info = ByteBuffer.allocate(sdk < ANDROID_16 ? SIZE : SIZE_ANDROID_16).order(ByteOrder.LITTLE_ENDIAN);
        boolean connected = state != SYN_SENT && state != CLOSE && state != LISTEN;
        int size = connected ? local ? 65483 : 1448 : 536; // of a segment
        int roundTrip = connected ? local ? 50 : 20000 : 0; // in microseconds
        info.put((byte) state).put(5, (byte) (connected ? OPTIONS : 0)).put(6, (byte) (connected ? WINDOW_SCALES : 0));
        info.position(8);
        info.putInt(connected ? 200000 + roundTrip : 1000000).putInt(connected ? 40000 : 0); // how long it waits to send again, and to acknowledge
        info.putInt(state == LISTEN ? 0 : size).putInt(connected ? 536 : 0);
        info.position(60); // none are lost or under way, and the last ones were just now
        info.putInt(connected ? local ? 65535 : 1500 : 0).putInt(connected ? RECEIVE_SPACE : 0);
        info.putInt(roundTrip).putInt(connected ? roundTrip / 2 : 250000);
        info.putInt(NO_THRESHOLD).putInt(WINDOW).putInt(connected ? size : 0).putInt(REORDERING);
        info.putInt(0).putInt(connected ? RECEIVE_SPACE : 0).putInt(0);
        if (info.hasRemaining()) {
            info.putLong(0).putLong(-1); // there is no limit for the rate
        }
        return info.array();
    }

}
