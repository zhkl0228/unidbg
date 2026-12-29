package com.github.unidbg.ios.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

/**
 * The user and the groups of the process, which is root at first. Root may become anybody, and anybody else only who it was:
 * with the effective id goes the right to choose. The rules are those of newer kernels: iOS 7.1.2 forgets to change the
 * saved id with setreuid and setregid.
 */
public final class Credentials {

    private static final Logger log = LoggerFactory.getLogger(Credentials.class);

    /**
     * The ids of the user or of the group: the real one, the effective one, and the one that is saved.
     */
    private static final class Ids {
        private int real, effective, saved;

        private Runnable save() {
            int real = this.real, effective = this.effective, saved = this.saved;
            return () -> {
                this.real = real;
                this.effective = effective;
                this.saved = saved;
            };
        }
    }

    private static final int KEEP = -1;
    private static final int MAX_GROUPS = 16;
    private static final int MAX_LOGIN_NAME = 255; // with the zero at the end

    private final Ids user = new Ids(), group = new Ids();
    private int[] otherGroups = {}; // after the effective one
    private String login = "root";

    /**
     * @return gives this back what the current process has now
     */
    public Runnable save() {
        Runnable user = this.user.save(), group = this.group.save();
        int[] otherGroups = this.otherGroups;
        String login = this.login;
        return () -> {
            user.run();
            group.run();
            this.otherGroups = otherGroups;
            this.login = login;
        };
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("getuid", (emulator, arguments) -> toResult(user.real));
        calls.put("geteuid", (emulator, arguments) -> toResult(user.effective));
        calls.put("getgid", (emulator, arguments) -> toResult(group.real));
        calls.put("getegid", (emulator, arguments) -> toResult(group.effective));
        calls.put("setuid", (emulator, arguments) -> set(user, arguments.getInt(0)));
        calls.put("setgid", (emulator, arguments) -> set(group, arguments.getInt(0)));
        calls.put("seteuid", (emulator, arguments) -> setEffective(user, arguments.getInt(0)));
        calls.put("setegid", (emulator, arguments) -> setEffective(group, arguments.getInt(0)));
        calls.put("setreuid", (emulator, arguments) -> set(user, arguments.getInt(0), arguments.getInt(1)));
        calls.put("setregid", (emulator, arguments) -> set(group, arguments.getInt(0), arguments.getInt(1)));
        calls.put("getgroups", this::getGroups);
        calls.put("setgroups", this::setGroups);
        calls.put("initgroups", this::setGroups); // whose third argument is for a service that iOS does not have
        calls.put("gettid", (emulator, arguments) -> -UnixEmulator.ESRCH); // pthread_getugid_np: no thread has ids of its own
        calls.put("issetugid", (emulator, arguments) -> 0);
        calls.put("getlogin", this::getLogin);
        calls.put("setlogin", this::setLogin);
        calls.put("quotactl", (emulator, arguments) -> -UnixEmulator.EOPNOTSUPP); // also to ask for the quota of a user
        calls.put("persona", Credentials::persona);
        for (String name : REFUSED) {
            calls.put(name, (emulator, arguments) -> {
                log.warn("The system call {} changes the whole system and fails with EPERM, as for an app: LR={}", name, emulator.getContext().getLRPointer());
                return -UnixEmulator.EPERM;
            });
        }
    }

    private static final String[] REFUSED = {
            "acct", "adjtime", "audit", "auditctl", "auditon", "chroot", "fmount", "funmount", "mount", "pivot_root", "reboot",
            "setaudit_addr", "setauid", "settimeofday", "swapon", "undelete",
    };

    private static final int PERSONA_OP_ALLOC = 1;
    private static final int PERSONA_OP_DEALLOC = 2;
    private static final int PERSONA_OP_GET = 3;
    private static final int PERSONA_OP_INFO = 4;
    private static final int PERSONA_OP_PIDINFO = 5;
    private static final int PERSONA_OP_FIND = 6;

    /**
     * A persona is another user of the same device, such as one that a company manages, which systems after iOS 7 know. There
     * is none.
     */
    private static int persona(Emulator<?> emulator, Arguments arguments) {
        switch (arguments.getInt(0)) {
            case PERSONA_OP_ALLOC:
            case PERSONA_OP_DEALLOC:
                return -UnixEmulator.EPERM;
            case PERSONA_OP_FIND:
                arguments.getPointer(4).setLong(0, 0); // how many it has found
                return -UnixEmulator.ESRCH;
            case PERSONA_OP_GET:
            case PERSONA_OP_INFO:
            case PERSONA_OP_PIDINFO:
                return -UnixEmulator.ESRCH;
            default:
                return -UnixEmulator.ENOSYS;
        }
    }

    /**
     * An id is an unsigned number, and not an error.
     */
    private static long toResult(int id) {
        return id & 0xffffffffL;
    }

    /**
     * @return the effective, the real and the saved ids, each of the user and then of the group
     */
    public int[] getIds() {
        return new int[]{user.effective, group.effective, user.real, group.real, user.saved, group.saved};
    }

    public int getUid() {
        return user.real;
    }

    public int getEffectiveUid() {
        return user.effective;
    }

    public boolean isRoot() {
        return user.effective == 0;
    }

    private int set(Ids ids, int id) {
        if (isRoot()) {
            ids.real = id;
            ids.saved = id;
        } else if (id != ids.real && id != ids.saved) {
            return -UnixEmulator.EPERM;
        }
        ids.effective = id;
        return 0;
    }

    private int setEffective(Ids ids, int id) {
        if (id != ids.real && id != ids.saved && !isRoot()) {
            return -UnixEmulator.EPERM;
        }
        ids.effective = id;
        return 0;
    }

    private static boolean mayTake(Ids ids, int id) {
        return id == KEEP || id == ids.real || id == ids.effective || id == ids.saved;
    }

    private int set(Ids ids, int real, int effective) {
        if (!(mayTake(ids, real) && mayTake(ids, effective)) && !isRoot()) {
            return -UnixEmulator.EPERM;
        }
        ids.real = real == KEEP ? ids.real : real;
        ids.effective = effective == KEEP ? ids.effective : effective;
        if (ids.saved != real && ids.saved != effective) {
            ids.saved = ids.effective;
        }
        return 0;
    }

    private int getGroups(Emulator<?> emulator, Arguments arguments) {
        int size = arguments.getInt(0);
        int count = 1 + otherGroups.length;
        if (size == 0) {
            return count;
        }
        if (size < count) {
            return -UnixEmulator.EINVAL;
        }
        Pointer list = arguments.getPointer(1);
        list.setInt(0, group.effective);
        list.write(4, otherGroups, 0, otherGroups.length);
        return count;
    }

    /**
     * The first one becomes the effective one, which is that of root without any.
     */
    private int setGroups(Emulator<?> emulator, Arguments arguments) {
        int count = arguments.getInt(0);
        if (count < 0 || count > MAX_GROUPS) {
            return -UnixEmulator.EINVAL;
        }
        int[] groups = count == 0 ? new int[1] : arguments.getPointer(1).getIntArray(0, count);
        if (!isRoot()) {
            return -UnixEmulator.EPERM;
        }
        group.effective = groups[0];
        otherGroups = Arrays.copyOfRange(groups, 1, groups.length);
        return 0;
    }

    private int getLogin(Emulator<?> emulator, Arguments arguments) {
        int length = (int) Math.min(arguments.getInt(1) & 0xffffffffL, MAX_LOGIN_NAME);
        byte[] name = Arrays.copyOf(login.getBytes(StandardCharsets.UTF_8), length);
        if (length > 0) {
            arguments.getPointer(0).write(0, name, 0, length);
        }
        return 0;
    }

    private int setLogin(Emulator<?> emulator, Arguments arguments) {
        if (!isRoot()) {
            return -UnixEmulator.EPERM;
        }
        String name = arguments.getPointer(0).getString(0);
        if (name.getBytes(StandardCharsets.UTF_8).length >= MAX_LOGIN_NAME) {
            return -UnixEmulator.EINVAL;
        }
        login = name;
        return 0;
    }

}
