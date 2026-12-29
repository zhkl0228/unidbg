package com.github.unidbg.linux.syscall;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Map;
import java.util.function.BiPredicate;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * The user and the groups of the process, which is root at first. Root may become anybody, and anybody else only who it was:
 * with the effective id goes the right to choose. Here they are those of the process, where Linux has some for each thread and
 * the C library gives all of them the same.
 */
public final class Credentials {

    private static final Logger log = LoggerFactory.getLogger(Credentials.class);

    /**
     * The ids of the user or of the group: the real one, the effective one, the one that is saved, and the one for files.
     */
    private static final class Ids {
        private int real, effective, saved, file;

        private boolean has(int id) {
            return id == real || id == effective || id == saved;
        }

        private void setEffective(int id) {
            effective = id;
            file = id;
        }

        private void setAll(int id) {
            real = id;
            saved = id;
            setEffective(id);
        }

        private Runnable save() {
            int real = this.real, effective = this.effective, saved = this.saved, file = this.file;
            return () -> {
                this.real = real;
                this.effective = effective;
                this.saved = saved;
                this.file = file;
            };
        }

        @Override
        public String toString() {
            return IntStream.of(real, effective, saved, file).mapToObj(Integer::toUnsignedString).collect(Collectors.joining("\t"));
        }
    }

    private static final int KEEP = -1;

    /**
     * @return gives this back what the current process has now
     */
    public Runnable save() {
        Runnable user = this.user.save(), group = this.group.save();
        int[] groups = this.groups;
        long effective = this.effective, permitted = this.permitted, inheritable = this.inheritable;
        return () -> {
            user.run();
            group.run();
            this.groups = groups;
            this.effective = effective;
            this.permitted = permitted;
            this.inheritable = inheritable;
        };
    }

    private final Ids user = new Ids(), group = new Ids();
    private int[] groups = {};
    private final BiPredicate<Emulator<?>, Integer> threads;

    /**
     * @param threads whether there is a thread with an id
     */
    public Credentials(BiPredicate<Emulator<?>, Integer> threads) {
        this.threads = threads;
    }

    public void addTo(Map<String, Syscall> calls) {
        add(calls, "getuid", (emulator, arguments) -> user.real);
        add(calls, "geteuid", (emulator, arguments) -> user.effective);
        add(calls, "getgid", (emulator, arguments) -> group.real);
        add(calls, "getegid", (emulator, arguments) -> group.effective);
        add(calls, "getresuid", (emulator, arguments) -> get(arguments, user));
        add(calls, "getresgid", (emulator, arguments) -> get(arguments, group));
        add(calls, "setuid", (emulator, arguments) -> set(user, arguments.getInt(0)));
        add(calls, "setgid", (emulator, arguments) -> set(group, arguments.getInt(0)));
        add(calls, "setreuid", (emulator, arguments) -> set(user, arguments.getInt(0), arguments.getInt(1)));
        add(calls, "setregid", (emulator, arguments) -> set(group, arguments.getInt(0), arguments.getInt(1)));
        add(calls, "setresuid", (emulator, arguments) -> set(user, arguments.getInt(0), arguments.getInt(1), arguments.getInt(2)));
        add(calls, "setresgid", (emulator, arguments) -> set(group, arguments.getInt(0), arguments.getInt(1), arguments.getInt(2)));
        add(calls, "setfsuid", (emulator, arguments) -> setFile(user, arguments.getInt(0)));
        add(calls, "setfsgid", (emulator, arguments) -> setFile(group, arguments.getInt(0)));
        add(calls, "getgroups", this::getGroups);
        add(calls, "setgroups", this::setGroups);
        calls.put("capget", this::getCapabilities);
        calls.put("capset", this::setCapabilities);
        calls.put("perf_event_open", (emulator, arguments) -> -UnixEmulator.EACCES); // as for every app since Android 6.0
        for (String name : REFUSED) {
            calls.put(name, (emulator, arguments) -> {
                log.warn("The system call {} changes the whole system and fails with EPERM, as for an app: LR={}", name, emulator.getContext().getLRPointer());
                return -UnixEmulator.EPERM;
            });
        }
    }

    private static final String[] REFUSED = {
            "acct", "bpf", "chroot", "clock_settime", "delete_module", "finit_module", "init_module", "mount", "pivot_root", "quotactl",
            "reboot", "setdomainname", "sethostname", "setns", "settimeofday", "swapoff", "swapon", "syslog", "umount2", "unshare",
    };

    /**
     * On arm the call by the name is an old one for ids of 16 bits, which the C library does not use.
     */
    private static void add(Map<String, Syscall> calls, String name, Syscall call) {
        calls.put(name, call);
        calls.put(name + "32", call);
    }

    public int getUid() {
        return user.real;
    }

    public int getGid() {
        return group.real;
    }

    public boolean isRoot() {
        return user.effective == 0;
    }

    /**
     * @return whom a file belongs to that the process makes
     */
    public int getFileUid() {
        return user.file;
    }

    public int getFileGid() {
        return group.file;
    }

    private static final int FIRST_APP = 10000, LAST_APP = 19999; // for each user of the device
    private static final int USER_RANGE = 100000;
    private static final int AID_INET = 3003; // of those that have the permission to use the network
    private static final int AID_EVERYBODY = 9997;
    private static final int FIRST_CACHE_GID = 20000;
    private static final int FIRST_SHARED_GID = 50000;

    public static boolean isApp(int uid) {
        return uid % USER_RANGE >= FIRST_APP && uid % USER_RANGE <= LAST_APP;
    }

    /**
     * @param uid of an app that has the groups which zygote gives it, or of anybody else, without groups
     */
    public void setUser(int uid, int sdk) {
        user.setAll(uid);
        group.setAll(uid);
        groups = new int[0];
        if (isApp(uid)) {
            int first = uid / USER_RANGE * USER_RANGE, number = uid % USER_RANGE - FIRST_APP;
            IntStream.Builder groups = IntStream.builder().add(AID_INET).add(FIRST_SHARED_GID + number);
            if (sdk >= 21) {
                groups.add(first + AID_EVERYBODY);
            }
            if (sdk >= ANDROID_8) {
                groups.add(first + FIRST_CACHE_GID + number);
            }
            this.groups = groups.build().sorted().toArray();
        }
    }

    static final int ANDROID_8 = 26;

    /**
     * @return whether the process may give a file of the user and the group to others, of which -1 keeps the one that it has
     */
    public boolean canChangeOwner(int uid, int gid, int newUid, int newGid) {
        boolean isOwner = user.file == uid;
        return isRoot() || (newUid == KEEP || isOwner && newUid == uid) && (newGid == KEEP || isOwner && (newGid == gid || hasGroup(newGid)));
    }

    /**
     * @param access the bits of R_OK, W_OK and X_OK
     * @return whether the permissions that the guest gave the file keep the process from that. Root may do anything here.
     */
    public boolean isRefused(Inode inode, int access) {
        return !isRoot() && inode.isRefused(user.file, this::hasGroup, access);
    }

    private boolean hasGroup(int gid) {
        return group.file == gid || Arrays.stream(groups).anyMatch(id -> id == gid);
    }

    /**
     * @return the ids of the user as in /proc/self/status
     */
    public String getUserIds() {
        return user.toString();
    }

    public String getGroupIds() {
        return group.toString();
    }

    /**
     * @return the other groups that the process is in, with a space between them
     */
    public String getGroupList() {
        return Arrays.stream(groups).mapToObj(Integer::toUnsignedString).collect(Collectors.joining(" "));
    }

    private static int get(Arguments arguments, Ids ids) {
        arguments.getPointer(0).setInt(0, ids.real);
        arguments.getPointer(1).setInt(0, ids.effective);
        arguments.getPointer(2).setInt(0, ids.saved);
        return 0;
    }

    private int set(Ids ids, int id) {
        if (isRoot()) {
            ids.setAll(id);
        } else if (id == ids.real || id == ids.saved) {
            ids.setEffective(id);
        } else {
            return -UnixEmulator.EPERM;
        }
        return 0;
    }

    private int set(Ids ids, int real, int effective) {
        boolean allowed = (real == KEEP || real == ids.real || real == ids.effective) && (effective == KEEP || ids.has(effective));
        if (!allowed && !isRoot()) {
            return -UnixEmulator.EPERM;
        }
        boolean saves = real != KEEP || effective != KEEP && effective != ids.real;
        ids.real = real == KEEP ? ids.real : real;
        ids.setEffective(effective == KEEP ? ids.effective : effective);
        ids.saved = saves ? ids.effective : ids.saved;
        return 0;
    }

    private int set(Ids ids, int real, int effective, int saved) {
        boolean allowed = (real == KEEP || ids.has(real)) && (effective == KEEP || ids.has(effective)) && (saved == KEEP || ids.has(saved));
        if (!allowed && !isRoot()) {
            return -UnixEmulator.EPERM;
        }
        ids.real = real == KEEP ? ids.real : real;
        ids.setEffective(effective == KEEP ? ids.effective : effective);
        ids.saved = saved == KEEP ? ids.saved : saved;
        return 0;
    }

    /**
     * @return the one before, also when it stays
     */
    private int setFile(Ids ids, int id) {
        int last = ids.file;
        if (id != KEEP && (isRoot() || id == last || ids.has(id))) {
            ids.file = id;
        }
        return last;
    }

    private static final int CAPABILITY_VERSION_1 = 0x19980330; // with 32 of them
    private static final int CAPABILITY_VERSION_2 = 0x20071026;
    private static final int CAPABILITY_VERSION_3 = 0x20080522;

    private static boolean isKernelBefore(Emulator<?> emulator, int major, int minor) {
        return ((AndroidSyscallHandler) emulator.getSyscallHandler()).isKernelBefore((AndroidEmulator) emulator, major, minor);
    }

    /**
     * @return the capabilities that the kernel knows: up to CAP_BLOCK_SUSPEND, CAP_AUDIT_READ, CAP_BPF or CAP_CHECKPOINT_RESTORE
     */
    static long getCapabilities(Emulator<?> emulator) {
        int last = isKernelBefore(emulator, 3, 16) ? 36 : isKernelBefore(emulator, 5, 8) ? 37 : isKernelBefore(emulator, 5, 9) ? 39 : 40;
        return (1L << last + 1) - 1;
    }

    static boolean isCapability(Emulator<?> emulator, long number) {
        return number >= 0 && number < Long.SIZE && (getCapabilities(emulator) >> number & 1) != 0;
    }

    /**
     * @return what the kernel tells of a set, from which older ones do not take those that they do not know
     */
    static long getVisible(Emulator<?> emulator, long set) {
        return isKernelBefore(emulator, 3, 10) ? set : set & getCapabilities(emulator);
    }

    private long effective = -1, permitted = -1, inheritable; // while an id is that of root

    public long getPermitted(Emulator<?> emulator) {
        return user.has(0) ? getVisible(emulator, permitted) : 0;
    }

    public long getEffective(Emulator<?> emulator) {
        return isRoot() ? getVisible(emulator, effective) : 0;
    }

    public long getInheritable() {
        return inheritable;
    }

    /**
     * @return how many numbers each of the sets takes, 0 for a version that Linux does not have, instead of which the guest gets the last one
     */
    private static int checkVersion(Pointer header) {
        switch (header.getInt(0)) {
            case CAPABILITY_VERSION_1:
                return 1;
            case CAPABILITY_VERSION_2:
            case CAPABILITY_VERSION_3:
                return 2;
            default:
                header.setInt(0, CAPABILITY_VERSION_3);
                return 0;
        }
    }

    private int getCapabilities(Emulator<?> emulator, Arguments arguments) {
        Pointer header = arguments.getPointer(0);
        Pointer data = arguments.getOptionalPointer(1);
        int count = checkVersion(header);
        if (count == 0) {
            return data == null ? 0 : -UnixEmulator.EINVAL; // it asks for the version
        }
        if (!isThread(emulator, header.getInt(4))) {
            return -UnixEmulator.ESRCH;
        }
        if (data == null) {
            return -UnixEmulator.EFAULT;
        }
        for (int i = 0; i < count; i++) {
            data.setInt(i * 12L, (int) (getEffective(emulator) >> i * 32));
            data.setInt(i * 12L + 4, (int) (getPermitted(emulator) >> i * 32));
            data.setInt(i * 12L + 8, (int) (inheritable >> i * 32));
        }
        return 0;
    }

    private boolean isThread(Emulator<?> emulator, int id) {
        return ProcessIds.isSelf(emulator, id) || threads.test(emulator, id);
    }

    private static long readCapabilities(Pointer data, int count, int offset) {
        return data.getInt(offset) & 0xffffffffL | (count == 1 ? 0 : (long) data.getInt(offset + 12L) << 32);
    }

    /**
     * A process can only give them up.
     */
    private int setCapabilities(Emulator<?> emulator, Arguments arguments) {
        Pointer header = arguments.getPointer(0);
        Pointer data = arguments.getPointer(1);
        int count = checkVersion(header);
        if (count == 0) {
            return -UnixEmulator.EINVAL;
        }
        if (!isThread(emulator, header.getInt(4))) {
            return -UnixEmulator.EPERM;
        }
        long newEffective = readCapabilities(data, count, 0), newPermitted = readCapabilities(data, count, 4), newInheritable = readCapabilities(data, count, 8);
        if ((newPermitted & ~getPermitted(emulator)) != 0 || (newEffective & ~newPermitted) != 0 || (newInheritable & ~(inheritable | getPermitted(emulator))) != 0) {
            return -UnixEmulator.EPERM;
        }
        effective = newEffective;
        permitted = newPermitted;
        inheritable = newInheritable;
        return 0;
    }

    private int getGroups(Emulator<?> emulator, Arguments arguments) {
        int size = arguments.getInt(0);
        if (size == 0) {
            return groups.length;
        }
        if (size < groups.length) {
            return -UnixEmulator.EINVAL;
        }
        if (groups.length > 0) {
            arguments.getPointer(1).write(0, groups, 0, groups.length);
        }
        return groups.length;
    }

    private int setGroups(Emulator<?> emulator, Arguments arguments) {
        if (!isRoot()) {
            return -UnixEmulator.EPERM;
        }
        int size = arguments.getInt(0);
        groups = size == 0 ? new int[0] : arguments.getPointer(1).getIntArray(0, size);
        Arrays.sort(groups); // as the kernel does
        return 0;
    }

}
