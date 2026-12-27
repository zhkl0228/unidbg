package com.github.unidbg.ios.mach;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * A port: the messages that were sent to it, and that nobody has received yet. It has one receive right, which the process
 * has, or for a port of the kernel and of the services something outside of it.
 */
public class MachPort implements MessageSource, Mach {

    private final String description; // of one that the process does not receive from, else null
    private MachService service; // that answers, null for another port

    private boolean active = true;
    private final Deque<MachMessage> messages = new ArrayDeque<>();
    int limit = MACH_PORT_QLIMIT_DEFAULT;
    int sequence; // of the next message that is received
    private final Set<PortSet> sets = new LinkedHashSet<>();

    int makeSendCount;
    int sendRights;
    int sendOnceRights;

    long context;
    boolean guarded;
    boolean strictGuard;
    boolean temporaryOwner;

    /**
     * The name that has the receive right, a send right or both.
     */
    PortEntry entry;
    private final List<PortEntry> sendOnceEntries = new ArrayList<>();

    /**
     * The send-once rights that get a notification: when there is no send right any more, and when the receive right is gone.
     */
    MachPort noSendersRequest;
    MachPort destroyedRequest;

    /**
     * A port that the process receives from.
     */
    MachPort() {
        this(null);
    }

    /**
     * A port of the kernel.
     */
    public MachPort(String description) {
        this(description, null);
    }

    /**
     * A port of a service.
     */
    public MachPort(String description, MachService service) {
        this.description = description;
        this.service = service;
    }

    /**
     * @return whether messages go to the kernel or to a service
     */
    final boolean isOutside() {
        return description != null || service != null;
    }

    final MachService getService() {
        return service;
    }

    /**
     * Gives a service the receive right, which came to it with a message.
     */
    final void setService(MachService service) {
        this.service = service;
    }

    @Override
    public final boolean isActive() {
        return active;
    }

    /**
     * @return the name of the receive right
     */
    public final int getName() {
        return entry.name;
    }

    /**
     * @return the size of the first message without the trailer
     */
    public final int getMessageSize() {
        return messages.element().getSize();
    }

    /**
     * Puts in the queue what has become due.
     */
    void refresh() {
    }

    @Override
    public final boolean hasMessage() {
        refresh();
        return !messages.isEmpty();
    }

    @Override
    public final MachPort select() {
        return this;
    }

    final MachMessage peek() {
        return messages.element();
    }

    /**
     * Takes the first message, which makes room for another one.
     */
    final MachMessage take() {
        MachMessage message = messages.remove();
        for (PortEntry entry : getSenders()) {
            if (entry.armed) {
                entry.armed = false;
                Notification.sendSendPossible(entry.cancelRequest(), entry.name);
            }
        }
        return message;
    }

    final int getMessageCount() {
        return messages.size();
    }

    final boolean isFull() {
        return messages.size() >= limit;
    }

    final void send(MachMessage message) {
        messages.add(message);
        sets.forEach(set -> set.onMessage(this));
    }

    final Set<PortSet> getSets() {
        return sets;
    }

    final void leaveSets() {
        sets.forEach(set -> set.remove(this));
        sets.clear();
    }

    public final PortRight makeSend() {
        makeSendCount++;
        sendRights++;
        return new PortRight(this, MACH_MSG_TYPE_MOVE_SEND);
    }

    final PortRight copySend() {
        sendRights++;
        return new PortRight(this, MACH_MSG_TYPE_MOVE_SEND);
    }

    final PortRight makeSendOnce() {
        sendOnceRights++;
        return new PortRight(this, MACH_MSG_TYPE_MOVE_SEND_ONCE);
    }

    final void addSendOnce(PortEntry entry) {
        sendOnceEntries.add(entry);
    }

    final void removeSendOnce(PortEntry entry) {
        sendOnceEntries.remove(entry);
    }

    final void releaseSend() {
        if (active && --sendRights == 0) {
            notifyNoSenders();
        }
    }

    private void notifyNoSenders() {
        if (service != null) {
            service.close();
        }
        if (noSendersRequest != null) {
            MachPort request = noSendersRequest;
            noSendersRequest = null;
            Notification.sendNoSenders(request, makeSendCount);
        }
    }

    /**
     * @param request null for no notification any more
     * @param sync    the notification comes at once without a send right, unless fewer than that were made
     * @return the former request, null without one
     */
    final MachPort requestNoSenders(MachPort request, int sync) {
        MachPort previous = noSendersRequest;
        noSendersRequest = request;
        if (sendRights == 0 && Integer.compareUnsigned(sync, makeSendCount) <= 0) {
            notifyNoSenders();
        }
        return previous;
    }

    /**
     * Whoever has the receive right gets a notification in place of the message that was to come.
     */
    final void releaseSendOnce() {
        Notification.sendSendOnce(this);
    }

    /**
     * The process does not have the receive right any more: a message has it, or it is destroyed.
     */
    final void clearReceiver() {
        leaveSets();
        makeSendCount = 0;
        sequence = 0;
        context = 0;
        guarded = strictGuard = false;
    }

    /**
     * @return what mach_port_get_attributes tells of a port that the process receives from
     */
    public final int[] getAttributes(int flavor) {
        switch (flavor) {
            case MACH_PORT_LIMITS_INFO:
                return new int[]{limit};
            case MACH_PORT_RECEIVE_STATUS: { // mach_port_status_t
                int flags = (temporaryOwner ? MACH_PORT_STATUS_FLAG_TEMPOWNER | MACH_PORT_STATUS_FLAG_IMP_DONATION : 0) |
                        (guarded ? MACH_PORT_STATUS_FLAG_GUARDED : 0) |
                        (strictGuard ? MACH_PORT_STATUS_FLAG_STRICT_GUARD : 0);
                refresh();
                return new int[]{sets.size(), sequence, makeSendCount, limit, getMessageCount(), sendOnceRights,
                        sendRights > 0 ? 1 : 0, destroyedRequest == null ? 0 : 1, noSendersRequest == null ? 0 : 1, flags};
            }
            default:
                throw new UnsupportedOperationException("mach_port_get_attributes flavor=" + flavor + ", port=" + this);
        }
    }

    private List<PortEntry> getSenders() {
        List<PortEntry> senders = new ArrayList<>(sendOnceEntries);
        if (entry != null) {
            senders.add(entry);
        }
        return senders;
    }

    /**
     * Its receive right is gone. The names of the other rights become dead.
     */
    public final void destroy() {
        if (destroyedRequest != null) {
            MachPort request = destroyedRequest;
            destroyedRequest = null;
            Notification.sendPortDestroyed(request, new PortRight(this, MACH_MSG_TYPE_MOVE_RECEIVE));
            return;
        }
        active = false;
        if (noSendersRequest != null) {
            noSendersRequest.releaseSendOnce();
        }
        List<MachMessage> lost = new ArrayList<>(messages);
        messages.clear();
        lost.forEach(MachMessage::destroy);
        getSenders().forEach(PortEntry::die);
        entry = null;
        sendOnceEntries.clear();
    }

    @Override
    public String toString() {
        return description != null ? description : "MachPort{entry=0x" + (entry == null ? "0" : Integer.toHexString(entry.name)) + ", messages=" + messages.size() + '}';
    }
}
