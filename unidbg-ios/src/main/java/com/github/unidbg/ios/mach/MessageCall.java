package com.github.unidbg.ios.mach;

import com.sun.jna.Pointer;

import java.util.concurrent.TimeUnit;

/**
 * A mach_msg: it sends a message, for which it may have to wait until there is room in the queue, and then it receives one.
 */
public final class MessageCall implements Mach {

    private final MachMessenger messenger;
    private final Pointer buffer;
    private final int option;
    private final int receiveSize;
    private final int receiveName;
    private final int timeout; // in milliseconds, for the send and for the receive
    private final Pointer receiveBuffer;
    private final Pointer auxiliaryBuffer; // for what goes beside the message that is received

    private MachMessage message; // until it is sent
    private MessageSource source; // then what a message is received from
    private long startNanos = System.nanoTime();

    private boolean done;
    private int result;

    MessageCall(MachMessenger messenger, Pointer buffer, int option, int receiveSize, int receiveName, int timeout, Pointer receiveBuffer, Pointer auxiliaryBuffer) {
        this.messenger = messenger;
        this.buffer = buffer;
        this.option = option;
        this.receiveSize = receiveSize;
        this.receiveName = receiveName;
        this.timeout = timeout;
        this.receiveBuffer = receiveBuffer;
        this.auxiliaryBuffer = auxiliaryBuffer;
    }

    void setMessage(MachMessage message) {
        this.message = message;
    }

    void fail(int result) {
        this.result = result;
        done = true;
    }

    void startReceive() {
        if ((option & MACH_RCV_MSG) == 0) {
            done = true;
            return;
        }
        startNanos = System.nanoTime();
        source = messenger.getPorts().getSource(receiveName);
        if (source == null) {
            fail(MACH_RCV_INVALID_NAME);
        }
    }

    /**
     * @return how long the call may wait now in milliseconds, negative without a limit
     */
    public long getTimeout() {
        return (option & (message == null ? MACH_RCV_TIMEOUT : MACH_SEND_TIMEOUT)) == 0 ? -1 : timeout & 0xffffffffL;
    }

    private boolean isTimeUp(int timeoutOption) {
        return (option & timeoutOption) != 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) >= (timeout & 0xffffffffL);
    }

    /**
     * Sends the message as soon as that is possible.
     *
     * @return whether the call does not have to wait any more
     */
    public boolean isReady() {
        if (message != null) {
            PortRight destination = message.destination;
            if (destination.type == MACH_MSG_TYPE_MOVE_SEND_ONCE || !destination.port.isActive() || !destination.port.isFull()) {
                messenger.deliver(message);
                message = null;
                startReceive();
            } else if (isTimeUp(MACH_SEND_TIMEOUT)) {
                giveBack(MACH_SEND_TIMED_OUT);
            } else {
                return false;
            }
        }
        return done || isChanged() || source.hasMessage() || isTimeUp(MACH_RCV_TIMEOUT);
    }

    /**
     * @return whether the name does not have the receive right any more, or the set is gone
     */
    private boolean isChanged() {
        return messenger.getPorts().getSource(receiveName) != source;
    }

    /**
     * @return whether it waits for a message of any port of a set, as a run loop does, and not for a certain reply
     */
    public boolean isFromSet() {
        return source instanceof PortSet;
    }

    private void giveBack(int result) {
        messenger.giveBack(message, buffer);
        message = null;
        fail(result);
    }

    /**
     * @return what the call returns, once it is ready
     */
    public int finish() {
        if (done) {
            return result;
        }
        if (isChanged()) {
            return MACH_RCV_PORT_CHANGED;
        }
        return source.hasMessage() ? messenger.receive(source.select(), receiveBuffer, option, receiveSize, auxiliaryBuffer) : MACH_RCV_TIMED_OUT;
    }

    /**
     * @return what the call returns when a signal ends the wait
     */
    public int interrupt() {
        if (message == null) {
            return MACH_RCV_INTERRUPTED;
        }
        giveBack(MACH_SEND_INTERRUPTED);
        return result;
    }

}
