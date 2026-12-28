package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.LongSupplier;
import java.util.stream.Collectors;

/**
 * The names that the process has for its rights to ports. What gives an error gives it as a KERN_* of {@link Mach}.
 */
public final class PortSpace implements Mach {

    private static final Logger log = LoggerFactory.getLogger(PortSpace.class);

    private static final int GENERATION_STEP = 4;
    private static final int LAST_GENERATION = 0xff;

    private final Map<Integer, PortEntry> entries = new HashMap<>();
    private final List<Integer> generations = new ArrayList<>(); // of the last name with each index
    private final Deque<Integer> freeIndexes = new ArrayDeque<>();

    public PortSpace() {
        generations.add(0); // no name has the index 0
    }

    private PortEntry createEntry(int type) {
        if (freeIndexes.isEmpty()) {
            freeIndexes.push(generations.size());
            generations.add(LAST_GENERATION);
        }
        int index = freeIndexes.pop();
        int generation = (generations.get(index) + GENERATION_STEP) & 0xff;
        generations.set(index, generation);
        PortEntry entry = new PortEntry(index << 8 | generation, type);
        entries.put(entry.name, entry);
        return entry;
    }

    /**
     * Removes a name. What it stood for has to be given up as well.
     */
    private void remove(PortEntry entry) {
        entries.remove(entry.name);
        freeIndexes.push(entry.name >>> 8);
        MachPort port = entry.port;
        if (port != null) {
            if (port.entry == entry) {
                port.entry = null;
            }
            port.removeSendOnce(entry);
        }
        Notification.sendPortDeleted(entry.cancelRequest(), entry.name);
    }

    /**
     * Has the name of a port stand for another right to it as well.
     */
    private PortEntry getEntry(MachPort port) {
        if (port.entry == null) {
            port.entry = createEntry(0);
            port.entry.port = port;
        }
        return port.entry;
    }

    public int createPort() {
        return add(new MachPort());
    }

    /**
     * @return the name of a new port with a receive right and a send right
     */
    public int createReplyPort() {
        MachPort port = new MachPort();
        add(port);
        return copyOut(port.makeSend());
    }

    private int add(MachPort port) {
        PortEntry entry = getEntry(port);
        entry.type = MACH_PORT_TYPE_RECEIVE;
        return entry.name;
    }

    /**
     * @param clock tells what mach_absolute_time does
     */
    public int createTimer(LongSupplier clock) {
        return add(new TimerPort(clock));
    }

    /**
     * mach_port_allocate
     *
     * @return the new name, MACH_PORT_NULL for a right that it does not create
     */
    public int allocate(int right) {
        switch (right) {
            case MACH_PORT_RIGHT_RECEIVE:
                return createPort();
            case MACH_PORT_RIGHT_PORT_SET: {
                PortEntry entry = createEntry(MACH_PORT_TYPE_PORT_SET);
                entry.set = new PortSet();
                return entry.name;
            }
            case MACH_PORT_RIGHT_DEAD_NAME: {
                PortEntry entry = createEntry(MACH_PORT_TYPE_DEAD_NAME);
                entry.references = 1;
                return entry.name;
            }
            default:
                return MACH_PORT_NULL;
        }
    }

    /**
     * Gives a right to the process.
     *
     * @return its name, MACH_PORT_DEAD when the port has died meanwhile
     */
    public int copyOut(PortRight right) {
        MachPort port = right.port;
        if (port == null) {
            return right.name;
        }
        if (!port.isActive()) {
            return MACH_PORT_DEAD;
        }
        if (right.type == MACH_MSG_TYPE_MOVE_SEND_ONCE) {
            PortEntry entry = createEntry(MACH_PORT_TYPE_SEND_ONCE);
            entry.references = 1;
            entry.port = port;
            port.addSendOnce(entry);
            return entry.name;
        }
        PortEntry entry = getEntry(port);
        merge(entry, right);
        return entry.name;
    }

    private static void merge(PortEntry entry, PortRight right) {
        if (right.type == MACH_MSG_TYPE_MOVE_RECEIVE) {
            entry.type |= MACH_PORT_TYPE_RECEIVE;
            return;
        }
        if (entry.has(MACH_PORT_TYPE_SEND)) {
            right.port.sendRights--; // the name has one already
        }
        entry.type |= MACH_PORT_TYPE_SEND;
        if (entry.references + 1 < MACH_PORT_UREFS_MAX) {
            entry.references++;
        }
    }

    /**
     * @param disposition the MACH_MSG_TYPE_* of how the process gives the right
     */
    private static boolean canCopyIn(PortEntry entry, int disposition) {
        switch (disposition) {
            case MACH_MSG_TYPE_MAKE_SEND:
            case MACH_MSG_TYPE_MAKE_SEND_ONCE:
            case MACH_MSG_TYPE_MOVE_RECEIVE:
                return entry.has(MACH_PORT_TYPE_RECEIVE);
            case MACH_MSG_TYPE_COPY_SEND:
            case MACH_MSG_TYPE_MOVE_SEND:
                return entry.has(MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_DEAD_NAME);
            case MACH_MSG_TYPE_MOVE_SEND_ONCE:
                return entry.has(MACH_PORT_TYPE_SEND_ONCE | MACH_PORT_TYPE_DEAD_NAME);
            default:
                return false;
        }
    }

    /**
     * @param recipes tells what the voucher is made of
     * @return the name of the voucher
     * @throws UnsupportedOperationException for a recipe that is not known
     */
    public int createVoucher(byte[] recipes) {
        return copyOut(makeVoucher(recipes));
    }

    /**
     * @throws UnsupportedOperationException for a recipe that is not known
     */
    PortRight makeVoucher(byte[] recipes) {
        VoucherPort voucher = VoucherPort.create(recipes, this);
        for (PortEntry entry : entries.values()) {
            if (entry.port instanceof VoucherPort && voucher.isSame((VoucherPort) entry.port)) {
                voucher = (VoucherPort) entry.port;
                break;
            }
        }
        return voucher.makeSend();
    }

    /**
     * @return whether a message may carry the voucher: none is as good as one
     */
    boolean canCopyInVoucher(int name, int disposition) {
        if (disposition != MACH_MSG_TYPE_COPY_SEND && disposition != MACH_MSG_TYPE_MOVE_SEND) {
            return false;
        }
        PortEntry entry = entries.get(name);
        return name == MACH_PORT_NULL || (entry != null && entry.has(MACH_PORT_TYPE_SEND) && entry.port instanceof VoucherPort);
    }

    /**
     * Takes a right from the process, or a new one of a port that it receives from. Only when it can give it.
     */
    private PortRight copyIn(PortEntry entry, int disposition) {
        MachPort port = entry.port;
        if (entry.has(MACH_PORT_TYPE_DEAD_NAME)) {
            if (disposition != MACH_MSG_TYPE_COPY_SEND) {
                releaseReference(entry, MACH_PORT_TYPE_DEAD_NAME);
            }
            return PortRight.createInvalid(disposition, MACH_PORT_DEAD);
        }
        switch (disposition) {
            case MACH_MSG_TYPE_MAKE_SEND:
                return port.makeSend();
            case MACH_MSG_TYPE_MAKE_SEND_ONCE:
                return port.makeSendOnce();
            case MACH_MSG_TYPE_MOVE_RECEIVE:
                port.clearReceiver();
                removeType(entry, MACH_PORT_TYPE_RECEIVE);
                return new PortRight(port, MACH_MSG_TYPE_MOVE_RECEIVE);
            case MACH_MSG_TYPE_COPY_SEND:
                return port.copySend();
            case MACH_MSG_TYPE_MOVE_SEND: {
                PortRight right = port.copySend();
                if (releaseReference(entry, MACH_PORT_TYPE_SEND)) {
                    port.sendRights--;
                }
                return right;
            }
            case MACH_MSG_TYPE_MOVE_SEND_ONCE:
                remove(entry);
                return new PortRight(port, MACH_MSG_TYPE_MOVE_SEND_ONCE);
            default:
                throw new IllegalStateException("disposition=" + disposition);
        }
    }

    /**
     * Gives up one reference to a send right or to a dead name.
     *
     * @return whether it was the last one: the name does not have the right any more
     */
    private boolean releaseReference(PortEntry entry, int type) {
        if (--entry.references > 0) {
            return false;
        }
        removeType(entry, type);
        return true;
    }

    private void removeType(PortEntry entry, int type) {
        entry.type &= ~type;
        if (entry.type == 0) {
            remove(entry);
        }
    }

    /**
     * Gives up the receive right of a name.
     */
    private void removeReceive(PortEntry entry) {
        MachPort port = entry.port;
        port.clearReceiver();
        removeType(entry, MACH_PORT_TYPE_RECEIVE);
        port.destroy();
    }

    private void removeSendOnce(PortEntry entry) {
        MachPort port = entry.port;
        remove(entry);
        port.releaseSendOnce();
    }

    private void removeSet(PortEntry entry) {
        remove(entry);
        entry.set.destroy();
    }

    private void releaseSend(PortEntry entry, int count) {
        entry.references -= count - 1;
        MachPort port = entry.port;
        if (releaseReference(entry, MACH_PORT_TYPE_SEND)) {
            port.releaseSend();
        }
    }

    /**
     * Takes a right for something else than the header of a message.
     *
     * @return null when the process cannot give it
     */
    PortRight copyIn(int name, int disposition) {
        PortEntry entry = entries.get(name);
        return entry != null && canCopyIn(entry, disposition) ? copyIn(entry, disposition) : null;
    }

    /**
     * Takes the two rights of the header of a message.
     *
     * @return the one to the destination, and the one to the port that a reply goes to
     */
    PortRight[] copyInHeader(int destination, int destinationDisposition, int reply, int replyDisposition) throws MachException {
        PortEntry destinationEntry = entries.get(destination);
        if (destinationEntry == null) {
            throw new MachException(MACH_SEND_INVALID_DEST);
        }
        if (!Mach.isValid(reply)) {
            checkDestination(destinationEntry, destinationDisposition);
            return new PortRight[]{copyIn(destinationEntry, destinationDisposition), PortRight.createInvalid(replyDisposition, reply)};
        }
        PortEntry replyEntry = entries.get(reply);
        if (replyEntry == null || !canCopyIn(replyEntry, replyDisposition)) {
            throw new MachException(MACH_SEND_INVALID_REPLY);
        }
        checkDestination(destinationEntry, destinationDisposition);
        if (destinationEntry != replyEntry) {
            PortRight right = copyIn(destinationEntry, destinationDisposition);
            return new PortRight[]{right, copyIn(replyEntry, replyDisposition)};
        }
        boolean moved = destinationDisposition == MACH_MSG_TYPE_MOVE_SEND;
        if (destinationDisposition == MACH_MSG_TYPE_MOVE_SEND_ONCE || replyDisposition == MACH_MSG_TYPE_MOVE_SEND_ONCE ||
                moved && replyDisposition == MACH_MSG_TYPE_MOVE_SEND && destinationEntry.references < 2) {
            throw new MachException(MACH_SEND_INVALID_DEST); // it has not got two of them
        }
        PortRight first = copyIn(destinationEntry, moved ? replyDisposition : destinationDisposition); // the last reference may be moved
        PortRight second = copyIn(destinationEntry, moved ? destinationDisposition : replyDisposition);
        return moved ? new PortRight[]{second, first} : new PortRight[]{first, second};
    }

    private static void checkDestination(PortEntry entry, int disposition) throws MachException {
        if (entry.has(MACH_PORT_TYPE_DEAD_NAME) || !canCopyIn(entry, disposition)) {
            throw new MachException(MACH_SEND_INVALID_DEST);
        }
    }

    /**
     * With MACH_SEND_NOTIFY: the notification that it is possible to send comes once there is room in the queue again.
     */
    void armRequest(int name) {
        PortEntry entry = entries.get(name);
        if (entry != null && entry.request != null && entry.sendPossible) {
            entry.armed = true;
        }
    }

    /**
     * @return what the process receives from with a name, null for another one
     */
    public MessageSource getSource(int name) {
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return null;
        }
        return entry.has(MACH_PORT_TYPE_RECEIVE) ? entry.port : entry.set;
    }

    public boolean hasName(int name) {
        return entries.containsKey(name);
    }

    /**
     * @return null for a name that does not stand for a set
     */
    public PortSet getSet(int name) {
        PortEntry entry = entries.get(name);
        return entry == null ? null : entry.set;
    }

    /**
     * @return null for a name that does not stand for a right to a port
     */
    public MachPort getPort(int name) {
        PortEntry entry = entries.get(name);
        return entry == null ? null : entry.port;
    }

    /**
     * mach_port_deallocate
     */
    public int deallocate(int name) {
        if (!Mach.isValid(name)) {
            return KERN_SUCCESS;
        }
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return KERN_INVALID_NAME;
        }
        if (entry.has(MACH_PORT_TYPE_DEAD_NAME)) {
            releaseReference(entry, MACH_PORT_TYPE_DEAD_NAME);
        } else if (entry.has(MACH_PORT_TYPE_SEND_ONCE)) {
            removeSendOnce(entry);
        } else if (entry.has(MACH_PORT_TYPE_SEND)) {
            releaseSend(entry, 1);
        } else {
            return KERN_INVALID_RIGHT;
        }
        return KERN_SUCCESS;
    }

    /**
     * mach_port_destroy
     */
    public int destroy(int name) {
        if (!Mach.isValid(name)) {
            return KERN_SUCCESS;
        }
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return KERN_INVALID_NAME;
        }
        if (entry.has(MACH_PORT_TYPE_RECEIVE) && isViolated(entry, 0, "destroy")) {
            return KERN_INVALID_RIGHT;
        }
        if (entry.has(MACH_PORT_TYPE_DEAD_NAME)) {
            remove(entry);
        } else if (entry.has(MACH_PORT_TYPE_PORT_SET)) {
            removeSet(entry);
        } else if (entry.has(MACH_PORT_TYPE_SEND_ONCE)) {
            removeSendOnce(entry);
        } else {
            boolean receive = entry.has(MACH_PORT_TYPE_RECEIVE);
            if (entry.has(MACH_PORT_TYPE_SEND)) {
                releaseSend(entry, entry.references);
            }
            if (receive) {
                removeReceive(entry);
            }
        }
        return KERN_SUCCESS;
    }

    /**
     * mach_port_mod_refs
     */
    public int modifyReferences(int name, int right, int delta) {
        if (Integer.compareUnsigned(right, MACH_PORT_RIGHT_NUMBER) >= 0) {
            return KERN_INVALID_VALUE;
        }
        if (!Mach.isValid(name)) {
            return right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_SEND_ONCE ? KERN_SUCCESS : KERN_INVALID_NAME;
        }
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return KERN_INVALID_NAME;
        }
        if (!entry.has(toType(right))) {
            return KERN_INVALID_RIGHT;
        }
        if (right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_DEAD_NAME) {
            return modifyReferences(entry, right, delta);
        }
        if (delta == 0) {
            return KERN_SUCCESS;
        }
        if (delta != -1) {
            return KERN_INVALID_VALUE;
        }
        switch (right) {
            case MACH_PORT_RIGHT_RECEIVE:
                if (entry.port.guarded) {
                    logViolation(entry, 0, "mod_refs");
                    return KERN_INVALID_RIGHT;
                }
                removeReceive(entry);
                break;
            case MACH_PORT_RIGHT_SEND_ONCE:
                removeSendOnce(entry);
                break;
            case MACH_PORT_RIGHT_PORT_SET:
                removeSet(entry);
                break;
        }
        return KERN_SUCCESS;
    }

    private int modifyReferences(PortEntry entry, int right, int delta) {
        long references = (long) entry.references + delta;
        if (references < 0) {
            return KERN_INVALID_VALUE;
        }
        if (delta > 0 && references >= MACH_PORT_UREFS_MAX) {
            return KERN_UREFS_OVERFLOW;
        }
        if (references > 0) {
            entry.references = (int) references;
        } else if (right == MACH_PORT_RIGHT_SEND) {
            releaseSend(entry, entry.references);
        } else {
            remove(entry);
        }
        return KERN_SUCCESS;
    }

    private static int toType(int right) {
        return MACH_PORT_TYPE_SEND << right;
    }

    /**
     * mach_port_type
     *
     * @return 0 without such a name
     */
    public int getType(int name) {
        if (name == MACH_PORT_DEAD) {
            return MACH_PORT_TYPE_DEAD_NAME;
        }
        PortEntry entry = entries.get(name);
        return entry == null ? 0 : entry.type | entry.getRequestType();
    }

    /**
     * @return in the order of their indexes
     */
    List<Integer> getNames() {
        return entries.keySet().stream().sorted(Comparator.comparingInt(name -> name >>> 8)).collect(Collectors.toList());
    }

    /**
     * mach_port_get_refs of a name that there is
     */
    int getReferences(int name, int right) {
        PortEntry entry = entries.get(name);
        if (!entry.has(toType(right))) {
            return 0;
        }
        return right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_DEAD_NAME ? entry.references : 1;
    }

    /**
     * What a trap gives that is for the send right to an object of the kernel.
     */
    public int checkSend(int name) {
        return Mach.isValid(name) ? check(name, MACH_PORT_TYPE_SEND) : KERN_INVALID_NAME;
    }

    /**
     * What a call gives that is for a receive right.
     */
    public int checkReceive(int name) {
        return check(name, MACH_PORT_TYPE_RECEIVE);
    }

    private int check(int name, int type) {
        if (!Mach.isValid(name)) {
            return KERN_INVALID_RIGHT;
        }
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return KERN_INVALID_NAME;
        }
        return entry.has(type) ? KERN_SUCCESS : KERN_INVALID_RIGHT;
    }

    int checkSet(int name) {
        return check(name, MACH_PORT_TYPE_PORT_SET);
    }

    /**
     * mach_port_move_member
     *
     * @param after the set that it is a member of then, MACH_PORT_NULL for none
     */
    public int moveMember(int member, int after) {
        int result = checkReceive(member);
        if (result == KERN_SUCCESS && after != MACH_PORT_NULL) {
            result = checkSet(after);
        }
        if (result != KERN_SUCCESS) {
            return result;
        }
        MachPort port = getPort(member);
        Objects.requireNonNull(port).leaveSets();
        if (after != MACH_PORT_NULL) {
            Objects.requireNonNull(getSet(after)).add(port);
        }
        return KERN_SUCCESS;
    }

    private int checkMember(int name, int set) {
        int result = !Mach.isValid(set) ? KERN_INVALID_RIGHT : checkReceive(name);
        return result == KERN_SUCCESS ? checkSet(set) : result;
    }

    /**
     * mach_port_insert_member
     */
    public int insertMember(int name, int set) {
        int result = checkMember(name, set);
        if (result != KERN_SUCCESS) {
            return result;
        }
        if (Objects.requireNonNull(getSet(set)).contains(getPort(name))) {
            return KERN_ALREADY_IN_SET;
        }
        Objects.requireNonNull(getSet(set)).add(getPort(name));
        return KERN_SUCCESS;
    }

    /**
     * mach_port_extract_member
     */
    public int extractMember(int name, int set) {
        int result = checkMember(name, set);
        if (result != KERN_SUCCESS) {
            return result;
        }
        MachPort port = getPort(name);
        if (!Objects.requireNonNull(port).getSets().remove(getSet(set))) {
            return KERN_NOT_IN_SET;
        }
        Objects.requireNonNull(getSet(set)).remove(port);
        return KERN_SUCCESS;
    }

    /**
     * mach_port_insert_right
     *
     * @param poly        the name with the right that the other name gets
     * @param disposition how poly gives it
     */
    public int insertRight(int name, int poly, int disposition) {
        PortEntry source = entries.get(poly);
        if (source == null) {
            return KERN_INVALID_NAME;
        }
        if (!canCopyIn(source, disposition)) {
            return KERN_INVALID_RIGHT;
        }
        if (!Mach.isValid(name)) {
            return KERN_INVALID_VALUE;
        }
        if (source.has(MACH_PORT_TYPE_DEAD_NAME)) {
            return KERN_INVALID_CAPABILITY;
        }
        if (!hasName(name) || disposition == MACH_MSG_TYPE_MOVE_RECEIVE) {
            throw new UnsupportedOperationException("mach_port_insert_right name=0x" + Integer.toHexString(name) + ", poly=0x" + Integer.toHexString(poly) + ", disposition=" + disposition);
        }
        if (name == poly && (disposition == MACH_MSG_TYPE_MOVE_SEND || disposition == MACH_MSG_TYPE_MOVE_SEND_ONCE)) {
            return KERN_SUCCESS; // it only moves back
        }
        if (PortRight.toType(disposition) == MACH_MSG_TYPE_MOVE_SEND_ONCE) {
            return KERN_NAME_EXISTS;
        }
        if (name != poly) {
            return KERN_RIGHT_EXISTS;
        }
        if (source.references + 1 >= MACH_PORT_UREFS_MAX) {
            return KERN_UREFS_OVERFLOW;
        }
        merge(source, copyIn(source, disposition));
        return KERN_SUCCESS;
    }

    /**
     * @return whether the receive right has a guard, and this is another one
     */
    private static boolean isViolated(PortEntry entry, long guard, String call) {
        MachPort port = entry.port;
        if (port.guarded && port.context != guard) {
            logViolation(entry, guard, call);
            return true;
        }
        return false;
    }

    /**
     * iOS ends the process with EXC_GUARD.
     */
    private static void logViolation(PortEntry entry, long guard, String call) {
        log.warn("Guard violation, which would end the process: call={}, name=0x{}, guard=0x{}, given=0x{}", call, Integer.toHexString(entry.name), Long.toHexString(entry.port.context), Long.toHexString(guard));
    }

    /**
     * mach_port_guard
     */
    public int guard(int name, long guard, boolean strict) {
        int result = checkGuard(name);
        if (result != KERN_SUCCESS) {
            return result;
        }
        MachPort port = getPort(name);
        if (Objects.requireNonNull(port).context != 0) {
            return KERN_INVALID_ARGUMENT;
        }
        port.context = guard;
        port.guarded = true;
        port.strictGuard = strict;
        return KERN_SUCCESS;
    }

    private int checkGuard(int name) {
        return Mach.isValid(name) ? checkReceive(name) : KERN_INVALID_NAME;
    }

    /**
     * mach_port_unguard
     */
    public int unguard(int name, long guard) {
        int result = checkGuard(name);
        if (result != KERN_SUCCESS) {
            return result;
        }
        PortEntry entry = entries.get(name);
        MachPort port = entry.port;
        if (!port.guarded || port.context != guard) {
            logViolation(entry, guard, "unguard");
            return KERN_INVALID_ARGUMENT;
        }
        port.context = 0;
        port.guarded = port.strictGuard = false;
        return KERN_SUCCESS;
    }

    /**
     * mach_port_set_context
     */
    int setContext(int name, long context) {
        int result = checkReceive(name);
        if (result != KERN_SUCCESS) {
            return result;
        }
        PortEntry entry = entries.get(name);
        if (entry.port.strictGuard) {
            logViolation(entry, context, "set_context");
            return KERN_INVALID_ARGUMENT;
        }
        entry.port.context = context;
        return KERN_SUCCESS;
    }

    /** Those of the last line only make the kernel refuse more: of who sends, of what is done with the right, or of the port for the reply. */
    private static final int MPO_KNOWN = MPO_CONTEXT_AS_GUARD | MPO_QLIMIT | MPO_TEMPOWNER | MPO_IMPORTANCE_RECEIVER | MPO_INSERT_SEND_RIGHT | MPO_STRICT
            | MPO_IMMOVABLE_RECEIVE | MPO_CONNECTION_PORT | MPO_REPLY_PORT | MPO_ENFORCE_REPLY_PORT_SEMANTICS;

    /**
     * mach_port_construct
     *
     * @return the new name, MACH_PORT_NULL for a limit out of the range
     */
    public int construct(int flags, int limit, long context) {
        if ((flags & ~MPO_KNOWN) != 0) {
            throw new UnsupportedOperationException("mach_port_construct flags=0x" + Integer.toHexString(flags) + ", limit=" + limit + ", context=0x" + Long.toHexString(context));
        }
        if ((flags & MPO_QLIMIT) != 0 && isInvalidLimit(limit)) {
            return MACH_PORT_NULL;
        }
        int name = createPort();
        MachPort port = getPort(name);
        Objects.requireNonNull(port).context = context;
        if ((flags & MPO_CONTEXT_AS_GUARD) != 0) {
            port.guarded = true;
            port.strictGuard = (flags & MPO_STRICT) != 0;
        }
        if ((flags & MPO_QLIMIT) != 0) {
            port.limit = limit;
        }
        port.temporaryOwner = (flags & MPO_TEMPOWNER) != 0;
        if ((flags & MPO_INSERT_SEND_RIGHT) != 0) {
            merge(port.entry, port.makeSend());
        }
        return name;
    }

    static boolean isInvalidLimit(int limit) {
        return Integer.compareUnsigned(limit, MACH_PORT_QLIMIT_MAX) > 0;
    }

    /**
     * mach_port_destruct
     *
     * @param delta how many references to the send right are given up with the receive right, as a negative number
     */
    public int destruct(int name, int delta, long guard) {
        if (!Mach.isValid(name)) {
            return KERN_INVALID_NAME;
        }
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return KERN_INVALID_NAME;
        }
        if (!entry.has(MACH_PORT_TYPE_RECEIVE) || delta != 0 && !entry.has(MACH_PORT_TYPE_SEND)) {
            return KERN_INVALID_RIGHT;
        }
        if (delta > 0) {
            return KERN_INVALID_VALUE;
        }
        if (isViolated(entry, guard, "destruct")) {
            return KERN_INVALID_ARGUMENT;
        }
        if (delta != 0) {
            int result = modifyReferences(entry, MACH_PORT_RIGHT_SEND, delta);
            if (result != KERN_SUCCESS) {
                return result;
            }
        }
        removeReceive(entry);
        return KERN_SUCCESS;
    }

    /**
     * mach_port_request_notification, whose right is given up when that fails.
     *
     * @param previous gets the right of the former request, an invalid one without any
     */
    int requestNotification(int name, int id, int sync, PortRight notify, Consumer<PortRight> previous) {
        MachPort port = getPort(name);
        MachPort last = null;
        int result;
        switch (id) {
            case MACH_NOTIFY_PORT_DESTROYED:
                result = sync == 0 ? checkReceive(name) : KERN_INVALID_VALUE;
                if (result == KERN_SUCCESS) {
                    last = Objects.requireNonNull(port).destroyedRequest;
                    port.destroyedRequest = notify.port;
                }
                break;
            case MACH_NOTIFY_NO_SENDERS:
                result = checkReceive(name);
                if (result == KERN_SUCCESS) {
                    last = Objects.requireNonNull(port).requestNoSenders(notify.port, sync);
                }
                break;
            case MACH_NOTIFY_SEND_POSSIBLE:
            case MACH_NOTIFY_DEAD_NAME:
                last = getRequest(name);
                result = Mach.isValid(name) ? request(name, id == MACH_NOTIFY_SEND_POSSIBLE, sync != 0, notify.port) : KERN_INVALID_ARGUMENT;
                break;
            default:
                result = KERN_INVALID_VALUE;
                break;
        }
        if (result == KERN_SUCCESS) {
            previous.accept(last == null ? PortRight.createInvalid(MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_PORT_NULL) : new PortRight(last, MACH_MSG_TYPE_MOVE_SEND_ONCE));
        } else {
            notify.release();
        }
        return result;
    }

    /**
     * The same as a trap, which there is since iOS 13.
     *
     * @param notify      the name of the port, whose right the process gives
     * @param disposition how it gives that
     * @param previous    gets the name of the former port
     */
    public int requestNotification(int name, int id, int sync, int notify, int disposition, IntConsumer previous) {
        if (PortRight.toType(disposition) != MACH_MSG_TYPE_MOVE_SEND_ONCE) {
            return MACH_SEND_INVALID_DEST; // has the caller send the message
        }
        PortRight right = Mach.isValid(notify) ? copyIn(notify, disposition) : PortRight.createInvalid(disposition, notify);
        if (right == null) {
            return KERN_INVALID_RIGHT;
        }
        return requestNotification(name, id, sync, right, last -> previous.accept(last.isValid() ? copyOut(last) : MACH_PORT_NULL));
    }

    /**
     * mach_port_request_notification with MACH_NOTIFY_SEND_POSSIBLE or MACH_NOTIFY_DEAD_NAME. Has the name forget the former
     * request, which goes back to the process.
     *
     * @param immediate whether what is so already counts
     * @param notify    null for no notification any more
     */
    int request(int name, boolean sendPossible, boolean immediate, MachPort notify) {
        PortEntry entry = entries.get(name);
        if (entry == null) {
            return KERN_INVALID_NAME;
        }
        if (notify == null && entry.request == null) {
            return KERN_SUCCESS;
        }
        if (entry.has(MACH_PORT_TYPE_DEAD_NAME) && (sendPossible || immediate)) {
            if (entry.references + 1 >= MACH_PORT_UREFS_MAX) {
                return KERN_UREFS_OVERFLOW;
            }
            entry.references++;
            Notification.sendDeadName(notify, name);
            return KERN_SUCCESS;
        }
        if (entry.port == null) {
            return entry.has(MACH_PORT_TYPE_DEAD_NAME) ? KERN_INVALID_ARGUMENT : KERN_INVALID_RIGHT;
        }
        entry.request = null;
        if (notify == null) {
            return KERN_SUCCESS;
        }
        MachPort port = entry.port;
        if (sendPossible && immediate && (entry.has(MACH_PORT_TYPE_SEND_ONCE) || port.isOutside() || !port.isFull())) {
            Notification.sendSendPossible(notify, name);
            return KERN_SUCCESS;
        }
        entry.request = notify;
        entry.sendPossible = sendPossible;
        entry.armed = sendPossible && immediate;
        return KERN_SUCCESS;
    }

    /**
     * @return null without one
     */
    MachPort getRequest(int name) {
        PortEntry entry = entries.get(name);
        return entry == null ? null : entry.request;
    }

}
