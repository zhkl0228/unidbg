package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Utils;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.Cpsr;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DatalessFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.LocalSocket;
import com.github.unidbg.ios.file.FifoFileIO;
import com.github.unidbg.ios.file.PipedFileIO;
import com.github.unidbg.ios.file.ReceiveWaiter;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.kevent.KEventFormat;
import com.github.unidbg.ios.kevent.KQueue;
import com.github.unidbg.ios.kevent.MessageArea;
import com.github.unidbg.ios.mach.AuthenticationService;
import com.github.unidbg.ios.mach.BoardService;
import com.github.unidbg.ios.mach.CaptiveService;
import com.github.unidbg.ios.mach.CellularPolicyService;
import com.github.unidbg.ios.mach.CommCenterServer;
import com.github.unidbg.ios.mach.CommCenterService;
import com.github.unidbg.ios.mach.DisplayService;
import com.github.unidbg.ios.mach.DynamicStore;
import com.github.unidbg.ios.mach.EventService;
import com.github.unidbg.ios.mach.GestaltService;
import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.iokit.Battery;
import com.github.unidbg.ios.iokit.HostRegistry;
import com.github.unidbg.ios.iokit.Registry;
import com.github.unidbg.ios.mach.IOKitServer;
import com.github.unidbg.ios.mach.HidService;
import com.github.unidbg.ios.mach.IdentifierService;
import com.github.unidbg.ios.mach.Launchd;
import com.github.unidbg.ios.mach.LocationService;
import com.github.unidbg.ios.mach.LsdServer;
import com.github.unidbg.ios.mach.LsdService;
import com.github.unidbg.ios.mach.MachMessage;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.NetworkExtensionService;
import com.github.unidbg.ios.mach.NotificationCenter;
import com.github.unidbg.ios.mach.Telephony;
import com.github.unidbg.ios.mach.SilentService;
import com.github.unidbg.ios.mach.TypeService;
import com.github.unidbg.ios.mach.WorkspaceService;
import com.github.unidbg.ios.mach.PortSpace;
import com.github.unidbg.ios.mach.NameServerService;
import com.github.unidbg.ios.mach.PowerService;
import com.github.unidbg.ios.mach.ProfileService;
import com.github.unidbg.ios.mach.RenderServer;
import com.github.unidbg.ios.mach.SandboxService;
import com.github.unidbg.ios.mach.SemaphorePort;
import com.github.unidbg.ios.mach.TaskRequests;
import com.github.unidbg.ios.mach.ThreadPort;
import com.github.unidbg.ios.security.SecurityService;
import com.github.unidbg.ios.security.TrustService;
import com.github.unidbg.ios.signal.SigAction;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.ios.syscall.Credentials;
import com.github.unidbg.ios.syscall.MemoryCalls;
import com.github.unidbg.ios.syscall.Priorities;
import com.github.unidbg.ios.syscall.ResourceLimits;
import com.github.unidbg.ios.struct.VMStatistics;
import com.github.unidbg.ios.struct.kernel.HostStatisticsReply;
import com.github.unidbg.ios.struct.kernel.HostStatisticsRequest;
import com.github.unidbg.ios.struct.kernel.MachMsgHeader;
import com.github.unidbg.ios.struct.kernel.MigReply;
import com.github.unidbg.ios.struct.kernel.Pthread;
import com.github.unidbg.ios.struct.kernel.PthreadRegistrationData;
import com.github.unidbg.ios.struct.attr.AttrList;
import com.github.unidbg.ios.struct.attr.AttributeSet;
import com.github.unidbg.ios.struct.kernel.Stat64;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.ios.struct.kernel.VmRemapReply;
import com.github.unidbg.ios.struct.kernel.VmRemapRequest;
import com.github.unidbg.ios.struct.kernel.VprocMigLookupReply;
import com.github.unidbg.ios.struct.kernel.VprocMigLookupRequest;
import com.github.unidbg.ios.thread.BsdThread;
import com.github.unidbg.ios.thread.WorkqueueThread;
import com.github.unidbg.ios.thread.SignalWaiter;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.signal.IntervalTimers;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.spi.SyscallHandler;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.ThreadTask;
import com.github.unidbg.unix.BlockingSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.SyscallNames;
import com.github.unidbg.unix.thread.MaskedPollWaiter;
import com.github.unidbg.unix.thread.PollWaiter;
import com.github.unidbg.unix.thread.WriteWaiter;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;
import java.util.function.IntSupplier;
import java.util.function.IntUnaryOperator;
import java.util.function.Supplier;
import java.util.function.ToIntBiFunction;
import java.util.function.ToIntFunction;

public abstract class DarwinSyscallHandler extends BlockingSyscallHandler<DarwinFileIO> implements SyscallHandler<DarwinFileIO>, DarwinSyscall  {

    private static final Logger log = LoggerFactory.getLogger(DarwinSyscallHandler.class);

    final long bootTime = System.currentTimeMillis();

    /** That of the version of the system. */
    SystemRelease release;

    static boolean isHostSystem(Emulator<?> emulator) {
        return ((MachOLoader) emulator.getMemory()).isHostSystem();
    }

    final Sysctls getSysctls(Emulator<?> emulator) {
        return isHostSystem(emulator) ? HostSystem.SYSCTLS : Sysctls.IPHONE;
    }

    /**
     * sysctl hw.machine
     */
    protected String getHwMachine() {
        return release.machine;
    }

    /**
     * sysctl hw.model
     */
    protected String getHwModel() {
        return release.model;
    }

    /**
     * sysctl hw.ncpu
     */
    protected int getHwNcpu() {
        return 2;
    }

    /**
     * The entitlements of the process, which decide what the system lets it do: those that the executable is signed with. An
     * executable that is not signed has none, and neither has the process when only a library is loaded.
     *
     * @return the property list, or null for none
     */
    protected byte[] getEntitlements(Emulator<?> emulator) {
        MachOModule program = ((MachOLoader) emulator.getMemory()).executableModule;
        return program == null ? null : program.getEntitlements();
    }

    /**
     * Who the signature says that the executable is: the identifier of the bundle for an app.
     *
     * @return null for an executable that is not signed, or when only a library is loaded
     */
    protected String getSigningIdentifier(Emulator<?> emulator) {
        MachOModule program = ((MachOLoader) emulator.getMemory()).executableModule;
        return program == null ? null : program.getSigningIdentifier();
    }

    /**
     * Whether the process is in a sandbox, which denies it every operation that it asks about except on its own files, as an app is.
     * Programs of the system can be outside of one, and one of macOS is unless it has the entitlement com.apple.security.app-sandbox.
     */
    protected boolean isSandboxed() {
        return sandboxed;
    }

    static final String APP_SANDBOX = "com.apple.security.app-sandbox";

    private boolean sandboxed = true;

    final void setSandboxed(boolean sandboxed) {
        this.sandboxed = sandboxed;
    }

    /**
     * @return where the files of a process in a sandbox are
     */
    final String getContainer(Emulator<?> emulator) {
        String home = ((MachOLoader) emulator.getMemory()).homeDirectory;
        return isHostSystem(emulator) ? home + "/Library/Containers/" + getSigningIdentifier(emulator) + "/Data" : home;
    }

    /**
     * secinitd makes the container that the program does not have yet.
     */
    private SandboxService createSandbox(Emulator<?> emulator) {
        String container = getContainer(emulator);
        File directory = new File(emulator.getFileSystem().getRootDir(), container);
        try {
            HostSystem.createHome(directory);
            FileUtils.forceMkdir(new File(directory, "SystemData"));
            FileUtils.forceMkdir(new File(directory, "tmp"));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return new SandboxService(getSigningIdentifier(emulator), container);
    }

    /**
     * sysctl kern.boottime
     */
    protected abstract void fillKernelBootTime(Pointer buffer);

    private long clockMillis, clockNanos; // the last time of currentTimeMillis, and when it was that first

    /**
     * @return the time of day, which has no microseconds in Java 8 and still goes on within a millisecond
     */
    final long currentTimeMicros() {
        long millis = currentTimeMillis();
        long nanos = System.nanoTime();
        if (millis != clockMillis) {
            clockMillis = millis;
            clockNanos = nanos;
        }
        return TimeUnit.MILLISECONDS.toMicros(millis) + Math.min(999, TimeUnit.NANOSECONDS.toMicros(nanos - clockNanos));
    }

    private boolean exitEndsCall;

    /**
     * Whether exit and abort only end the threads of the guest: the call into it gives the status, or fails. By default exit ends the
     * process of Java, and abort attaches the debugger.
     */
    public final void setExitEndsCall(boolean exitEndsCall) {
        this.exitEndsCall = exitEndsCall;
    }

    protected final void exit(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        if (exitEndsCall || emulator.getThreadDispatcher().getProcesses().isChild()) {
            emulator.getThreadDispatcher().exitProcess(status);
            return;
        }
        if (status != 0 || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("exit status=" + status);
        }
        System.exit(status);
    }

    private String abortReason; // null when the guest did not give one

    /**
     * What SIGABRT does without a handler.
     */
    private void abort(Emulator<?> emulator) {
        String reason = abortReason == null ? getCrashReason(emulator) : abortReason;
        end(emulator, Signals.SIGABRT, reason == null ? "The guest called abort(), and may have written the reason to its standard error or its log" : "The guest called abort() with a reason: " + reason);
    }

    @Override
    protected final String getCrashReason(Emulator<?> emulator) {
        List<String> reasons = new ArrayList<>();
        for (Module module : emulator.getMemory().getLoadedModules()) {
            if (!module.isVirtual()) {
                ((MachOModule) module).getCrashMessages().stream().filter(message -> !message.endsWith("abort() called")). // by abort itself, without any other
                        forEach(message -> reasons.add(module.name + ": " + message));
            }
        }
        return reasons.isEmpty() ? null : String.join("; ", reasons);
    }

    /**
     * abort by a library that tells why.
     */
    final int abort(Emulator<?> emulator, String reason) {
        abortReason = reason;
        try {
            return handleSignal(getSignals(emulator).send(getCurrentThread(emulator), Signals.SIGABRT));
        } finally {
            abortReason = null;
        }
    }

    /**
     * The guest ends itself, which ends the call as an invalid memory access does.
     *
     * @param signal that the parent of a child is told
     */
    final void end(Emulator<?> emulator, int signal, String message) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        if (dispatcher.getProcesses().isChild()) {
            log.warn("The {} ends: {}", dispatcher.getProcesses().getCurrent(), message);
            dispatcher.killProcess(signal);
            return;
        }
        if (!exitEndsCall) {
            System.err.println(message);
            emulator.attach().debug("abort() called");
        }
        throw new IllegalStateException(message);
    }

    private static final SyscallNames NAMES = new SyscallNames("/ios/syscalls.txt", 1);

    @Override
    protected final String getSyscallName(Emulator<?> emulator, int NR) {
        return NAMES.get(NR);
    }

    /**
     * A trap of Mach, whose number is negative, has no errno.
     */
    @Override
    protected final void returnResult(Emulator<?> emulator, int NR, long result) {
        if (NR < 0) {
            emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, result);
        } else {
            returnAddress(emulator, result);
        }
    }

    Credentials credentials;
    private ProcessIds processIds;
    private IntervalTimers intervalTimers; // null before the first system call
    MachTraps machTraps;
    private Priorities priorities;
    private ResourceLimits limits;
    private AsynchronousFiles asynchronousFiles;
    private DarwinLocks locks;
    private DescriptorGuards guards;

    /**
     * Fills {@link #syscalls}, with the first system call: then the emulator is there.
     */
    protected final void addSyscalls(Emulator<DarwinFileIO> emulator) {
        credentials = new Credentials();
        processIds = ProcessIds.createLeader(LAUNCHD_PID, emulator.getPid());
        intervalTimers = createIntervalTimers(emulator);
        machTraps = new MachTraps(this);
        credentials.addTo(syscalls);
        processIds.addTo(syscalls);
        syscalls.put("setitimer", this::setIntervalTimer);
        syscalls.put("getitimer", (e, arguments) -> intervalTimers.get(e, arguments));
        machTraps.addTo(syscalls);
        syscalls.put("__pthread_markcancel", this::pthread_markcancel);
        syscalls.put("__pthread_canceled", (e, arguments) -> cancellation.call(getThreadId(e), arguments.getInt(0)));
        priorities = new Priorities(credentials, processIds);
        priorities.addTo(syscalls);
        limits = new ResourceLimits(emulator, credentials);
        limits.addTo(syscalls);
        MemoryCalls.addTo(syscalls, getSharedMappings());
        new Processes(this, emulator, processIds).addTo(syscalls);
        new NamedSemaphores(this, fdMap).addTo(syscalls);
        asynchronousFiles = new AsynchronousFiles(this, fdMap);
        asynchronousFiles.addTo(syscalls);
        new FileCalls(this, emulator, fdMap).addTo(syscalls);
        locks = new DarwinLocks(this, emulator);
        syscalls.put("pselect", this::pselect);
        syscalls.put("pselect_nocancel", this::pselect);
        syscalls.put("flock", (e, arguments) -> locks.flock(fdMap.get(arguments.getInt(0)), arguments.getInt(1)));
        guards = new DescriptorGuards(this, emulator, fdMap);
        guards.addTo(syscalls);
        syscalls.put("objc_bp_assist_cfg_np", (e, arguments) -> 0); // libobjc tells the processor how to predict the branch of objc_msgSend
    }

    /**
     * For a system call that is not there. The guest goes on as with a kernel that does not have it.
     */
    protected final void rejectSyscall(Emulator<?> emulator, int NR) {
        if (NR < 0) {
            log.warn("The trap {} is not implemented and fails with KERN_INVALID_ARGUMENT: NR={}, LR={}", getSyscallName(emulator, NR), NR, emulator.getContext().getLRPointer());
            returnResult(emulator, NR, Mach.KERN_INVALID_ARGUMENT);
            return;
        }
        returnNotImplemented(emulator, NR);
        if (getSyscallName(emulator, NR) == null && sendToProcess(emulator, Signals.SIGSYS)) {
            throw new ThreadContextSwitchException();
        }
    }

    /**
     * Without a new time the timer goes on, unlike on Linux.
     */
    private int setIntervalTimer(Emulator<?> emulator, Arguments arguments) {
        return arguments.getOptionalPointer(1) == null ? intervalTimers.get(emulator, arguments, 2) : intervalTimers.set(emulator, arguments);
    }

    /**
     * Sends the signals of the timers that have expired while the threads wait. One that has only been started runs
     * first: its handler could not run before its code does.
     */
    @Override
    public final void onDispatch(Emulator<?> emulator) {
        Task main = emulator.getThreadDispatcher().getTask(0);
        if (intervalTimers != null && (main == null || main.isContextSaved())) {
            intervalTimers.expire(getSignals(emulator)::isHandled, signum -> {
                sendToProcess(emulator, signum);
                intervalTimers.goOn(signum); // at once, where Linux waits until the thread gets the signal
            });
        }
    }

    @Override
    public final long getNextSignalNanos() {
        return intervalTimers == null || !intervalTimers.isRunning() ? -1 : intervalTimers.getNextNanos(signum -> signals != null && signals.isHandled(signum));
    }

    /**
     * @param process null for one that is none of the guest
     */
    final int getParent(Emulator<?> emulator, GuestProcess process) {
        return process == null ? LAUNCHD_PID : processIds.getParent(emulator.getThreadDispatcher().getProcesses(), process);
    }

    final int getGroup(GuestProcess process) {
        return processIds.getGroup(process);
    }

    private static IntervalTimers createIntervalTimers(Emulator<?> emulator) {
        return new IntervalTimers(() -> emulator.getThreadDispatcher().getRunNanos());
    }

    /**
     * Makes a child that has a copy of the memory, see {@link GuestProcesses}. The sandbox of an app denies it, see {@link #isSandboxed()}.
     *
     * @return a negative errno. Else never, the thread leaves the call to get the pid of the child
     */
    protected int fork(Emulator<?> emulator) {
        return startProcess(emulator, false);
    }

    /**
     * @param sharesMemory for vfork: the child runs on the memory of the parent, whose thread goes on once the child has ended
     */
    final int startProcess(Emulator<?> emulator, boolean sharesMemory) {
        if (isSandboxed()) {
            log.warn("The guest wants to make another process, which the sandbox denies: LR={}", emulator.getContext().getLRPointer());
            return -UnixEmulator.EPERM;
        }
        int pid = incrementThreadId(emulator);
        log.debug("startProcess pid={}, sharesMemory={}, LR={}", pid, sharesMemory, emulator.getContext().getLRPointer());
        Backend backend = emulator.getBackend();
        boolean is32Bit = emulator.is32Bit();
        int isChild = is32Bit ? ArmConst.UC_ARM_REG_R1 : Arm64Const.UC_ARM64_REG_X1; // from which the library knows what it is
        backend.reg_write(isChild, 0);
        emulator.getThreadDispatcher().fork(pid, sharesMemory, sharesMemory, child -> {
            backend.reg_write(is32Bit ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, pid);
            backend.reg_write(isChild, 1);
        });
        throw new ThreadContextSwitchException().setReturnValue(pid);
    }

    @Override
    public final Runnable saveProcess(GuestProcess process) {
        List<Runnable> states = Arrays.asList(super.saveProcess(process), credentials.save(), priorities.save(), limits.save(), asynchronousFiles.save(), guards.save());
        IntervalTimers intervalTimers = this.intervalTimers;
        Signals signals = this.signals;
        ThreadCancellation cancellation = this.cancellation;
        PortSpace ports = this.ports;
        MachPort taskPort = this.taskPort;
        Map<Integer, ThreadPort> threadPorts = this.threadPorts;
        Map<Integer, Integer> lockOwners = this.lockOwners;
        Map<String, MachPort> services = this.services, servicePorts = this.servicePorts;
        MachMessenger messenger = this.messenger;
        Workqueue workqueue = this.workqueue;
        return () -> {
            states.forEach(Runnable::run);
            this.intervalTimers = intervalTimers;
            this.signals = signals;
            this.cancellation = cancellation;
            this.ports = ports;
            this.taskPort = taskPort;
            this.threadPorts = threadPorts;
            this.lockOwners = lockOwners;
            this.services = services;
            this.servicePorts = servicePorts;
            this.messenger = messenger;
            this.workqueue = workqueue;
        };
    }

    /**
     * A child has the handlers, but neither the signals that wait nor the timers, and none of the ports: it asks for them anew.
     */
    @Override
    public final void onForked(Emulator<?> emulator, GuestProcess parent, GuestProcess child) {
        processIds.addChild(parent, child);
        asynchronousFiles.onForked();
        for (Map.Entry<Integer, DarwinFileIO> file : new HashMap<>(fdMap).entrySet()) {
            if (file.getValue() instanceof KQueue || guards.isForProcess(file.getKey())) {
                fdMap.remove(file.getKey()); // stays open, for the parent
                setCloseOnExec(file.getKey(), false);
            }
        }
        intervalTimers = createIntervalTimers(emulator);
        Map<Integer, SigAction> actions = getSignals(emulator).getActions();
        signals = null;
        getSignals(emulator).setActions(actions);
        cancellation = new ThreadCancellation(NAMES);

        ports = new PortSpace();
        taskPort = createTaskPort();
        threadPorts = new HashMap<>();
        lockOwners = new HashMap<>();
        services = new HashMap<>();
        Map<String, MachPort> parentPorts = servicePorts;
        servicePorts = new HashMap<>();
        if (registrySupplier != null) {
            addServicePorts(emulator);
        }
        TaskRequests requests = messenger == null ? null : messenger.getTaskRequests();
        messenger = null;
        if (requests != null) {
            getMessenger(emulator).getTaskRequests().inherit(requests, port ->
                    parentPorts.entrySet().stream().filter(entry -> entry.getValue() == port).findFirst().map(entry -> getPort(entry.getKey())).orElse(null));
        }
        if (workqueue != null) {
            workqueue = workqueue.createForChild(getMessenger(emulator));
        }
    }

    @Override
    public final void onProcessEnd(Emulator<?> emulator, GuestProcess child) {
        super.onProcessEnd(emulator, child);
        child.setUser(credentials.getUid());
    }

    /**
     * One that ignores the signal does not have to wait for its children.
     */
    @Override
    public final void onChildEnded(Emulator<?> emulator, GuestProcess child) {
        SigAction action = getSignals(emulator).getAction(Signals.SIGCHLD);
        if (action != null && action.leavesNoChildren()) {
            emulator.getThreadDispatcher().getProcesses().remove(child);
        }
        sendToProcess(emulator, Signals.createChildInfo(child));
    }

    /**
     * Tells that the call failed and returns the errno.
     */
    private static void setCarry(Emulator<?> emulator) {
        if (emulator.is64Bit()) {
            Cpsr.getArm64(emulator.getBackend()).setCarry(true);
        } else {
            Cpsr.getArm(emulator.getBackend()).setCarry(true);
        }
    }

    /**
     * @param ret 0 or the negative errno, as a {@link com.github.unidbg.file.FileSystem} gives it
     */
    private static int logResult(String call, int ret) {
        if (ret == 0) {
            log.debug("{}", call);
        } else {
            log.info("{}, ret={}", call, ret);
        }
        return ret;
    }

    /**
     * An error is the number of it with the carry flag set.
     *
     * @param result what the call returns, or the negative number that Linux has for an error. For -1 the error is the one that
     *               {@link com.github.unidbg.memory.Memory#setErrno(int)} was called with, EPERM without that.
     */
    @Override
    public final void returnResult(Emulator<?> emulator, int result) {
        if (result < 0) {
            setCarry(emulator);
            result = result == -1 ? ((MachOLoader) emulator.getMemory()).takeSyscallErrno() : DarwinErrno.fromLinux(-result);
        }
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, result);
    }

    @Override
    protected final int getNonBlockFlag() {
        return IOConstants.O_NONBLOCK;
    }

    @Override
    protected final int getDupCloexecCommand() {
        return DarwinFileIO.F_DUPFD_CLOEXEC;
    }

    @Override
    protected final int getDontWaitFlag() {
        return SocketIO.MSG_DONTWAIT;
    }

    @Override
    protected final boolean raisesPipeSignal(int flags) {
        return (flags & SocketIO.MSG_NOSIGNAL) == 0;
    }

    /**
     * One for the process: its handler can run on another thread.
     */
    @Override
    protected final boolean raisePipeSignal(Emulator<?> emulator, Task thread) {
        return sendToProcess(emulator, Signals.SIGPIPE);
    }

    /**
     * One of nothing does not, except that it takes a message, and neither does one of what has no data.
     */
    @Override
    protected final boolean waitsToRead(DarwinFileIO file, int count) {
        return count > 0 && !(file instanceof DatalessFileIO) || file.isSocket() && ((SocketIO) file).hasMessages();
    }

    @Override
    protected final int receive(Emulator<?> emulator, DarwinFileIO file, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        SocketIO socket = (SocketIO) file;
        return receive(emulator, socket, len, flags,
                offset -> socket.receiveMessage(offset == 0 ? buf : buf.share(offset), len - offset, flags, src_addr, addrlen),
                size -> Math.min(size, len));
    }

    /**
     * @param call receives behind as many bytes as it gets, and gives the size
     * @param onEnd gets the size of all that was received, or a negative errno, and gives what the call of the guest returns
     */
    protected final int receive(Emulator<?> emulator, SocketIO socket, int len, int flags, IntUnaryOperator call, IntUnaryOperator onEnd) {
        int ret = socket.checkReceive(flags);
        if (ret != 0) {
            return ret;
        }
        IntSupplier receive = () -> onEnd.applyAsInt(call.applyAsInt(0));
        if (!waitsToRead(socket, len)) {
            return receive.getAsInt();
        }
        if ((flags & SocketIO.MSG_WAITALL) == 0 || socket.hasMessages()) {
            return waitToRead(emulator, socket, flags, receive);
        }
        ReceiveWaiter waiter = new ReceiveWaiter(socket, len, flags, call, onEnd);
        if (waiter.canDispatch()) {
            return waiter.getResult();
        }
        if (!waiter.isStarted() && isNonBlock(emulator, socket, flags)) {
            return failWithoutWaiting(emulator);
        }
        return waitFor(emulator, waiter);
    }

    @Override
    protected int read(Emulator<?> emulator, int fd, Pointer buffer, int count) {
        return readWhenReady(emulator, fd, count, file -> read(emulator, file, buffer, count));
    }

    private int readWhenReady(Emulator<?> emulator, int fd, int count, ToIntFunction<DarwinFileIO> call) {
        DarwinFileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return waitsToRead(file, count) ? waitToRead(emulator, file, () -> call.applyAsInt(file)) : call.applyAsInt(file);
    }

    private static final int UIO_MAXIOV = 1024;

    /**
     * @return whether a call takes that many buffers
     */
    protected static boolean isBufferCount(int iovcnt) {
        return iovcnt > 0 && iovcnt <= UIO_MAXIOV;
    }

    protected final int readv(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer iov = context.getPointerArg(1);
        int iovcnt = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("readv fd={}, iov={}, iovcnt={}, LR={}", fd, iov, iovcnt, context.getLRPointer());
        }
        if (!isBufferCount(iovcnt)) {
            return -UnixEmulator.EINVAL;
        }
        int capacity = getCapacity(emulator, iov, iovcnt);
        return readWhenReady(emulator, fd, capacity, file -> scatter(emulator, iov, iovcnt, buffer -> read(emulator, file, buffer, capacity)));
    }

    @Override
    protected final int write(Emulator<?> emulator, FileIO file, byte[] data) {
        if (file instanceof LimitedFileIO) {
            return waitToWrite(emulator, (LimitedFileIO) file, data, written -> onWritten(emulator, file, data, written));
        }
        return change(emulator, file, DarwinInode.NOTE_WRITE, () -> super.write(emulator, file, data));
    }

    /**
     * @param onCount gets how much was written, also when it fails
     * @return 0, or a negative errno
     */
    final int send(Emulator<?> emulator, SocketIO socket, byte[] data, IntConsumer onCount) {
        WriteWaiter waiter = createWriteWaiter(emulator, socket, data, 0, rest -> socket.write(rest, true));
        waiter.setOnCount(onCount);
        return waitToWrite(emulator, waiter);
    }

    @Override
    protected final int pwrite(Emulator<?> emulator, FileIO file, byte[] data, long offset) {
        return change(emulator, file, DarwinInode.NOTE_WRITE, () -> super.pwrite(emulator, file, data, offset));
    }

    @Override
    protected final int ftruncate(Emulator<?> emulator, FileIO file, long length) {
        return change(emulator, file, DarwinInode.NOTE_ATTRIB, () -> super.ftruncate(emulator, file, length));
    }

    /**
     * Tells the kqueues that watch a regular file of the call that changes it.
     *
     * @param note for what the call does besides making the file longer
     */
    private int change(Emulator<?> emulator, FileIO file, int note, IntSupplier call) {
        if (!(file instanceof RegularFileIO)) {
            return call.getAsInt();
        }
        RegularFileIO regularFile = (RegularFileIO) file;
        long length = regularFile.getLength();
        int ret = getSharedMappings().change(emulator, file, call);
        if (ret >= 0) {
            regularFile.getInode(emulator).post(regularFile.getLength() > length ? note | DarwinInode.NOTE_EXTEND : note);
        }
        return ret;
    }

    /**
     * Unlike on Linux the guest gets an error also when some of the data was written before it.
     */
    @Override
    protected final WriteWaiter createWriteWaiter(Emulator<?> emulator, LimitedFileIO file, byte[] data, int flags, WriteWaiter.Call call) {
        WriteWaiter waiter = super.createWriteWaiter(emulator, file, data, flags, call);
        waiter.setErrorFirst();
        return waiter;
    }

    /**
     * Makes of the kevent filters of a file what poll of XNU does.
     */
    @Override
    protected final int getPollResult(int fd, int events) {
        final int input = NewFileIO.POLLIN | DarwinFileIO.POLLRDNORM | DarwinFileIO.POLLPRI | DarwinFileIO.POLLRDBAND;
        final int output = NewFileIO.POLLOUT | DarwinFileIO.POLLWRBAND;
        if ((events & (input | output | NewFileIO.POLLHUP)) == 0) {
            return 0; // also for a file that is closed
        }
        DarwinFileIO file = fdMap.get(fd);
        if (file == null) {
            return NewFileIO.POLLNVAL;
        }
        int state = file.getPollEvents();
        int result = 0;
        if ((events & (input | NewFileIO.POLLHUP)) != 0 && (state & NewFileIO.POLLIN) != 0) {
            boolean ended = (state & DarwinFileIO.INPUT_ENDED) != 0;
            result |= ended ? NewFileIO.POLLHUP : 0;
            result |= events & (ended || !file.isSocket() ? input : NewFileIO.POLLIN | DarwinFileIO.POLLRDNORM);
        }
        if ((events & output) != 0 && (state & NewFileIO.POLLOUT) != 0) {
            result |= (state & DarwinFileIO.OUTPUT_ENDED) != 0 ? NewFileIO.POLLHUP : 0;
            result |= (result & NewFileIO.POLLHUP) == 0 ? events & output : 0;
        }
        return result;
    }

    protected final int poll(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer fds = context.getPointerArg(0);
        int nfds = context.getIntArg(1);
        int timeout = context.getIntArg(2); // negative for no limit
        if (log.isDebugEnabled()) {
            log.debug("poll fds={}, nfds={}, timeout={}", fds, nfds, timeout);
        }
        Poll poll = new Poll(fds, nfds, this::getPollResult);
        if (poll.isReady()) {
            return poll.finish();
        }
        // Without a word of a file that another thread closes meanwhile
        Poll later = new Poll(fds, nfds, (fd, events) -> fdMap.containsKey(fd) ? getPollResult(fd, events) : 0);
        return waitForFiles(emulator, later::isReady, later::finish, timeout);
    }

    protected final int select(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int nfds = context.getIntArg(0);
        Pointer timeval = context.getPointerArg(4);
        if (nfds < 0) {
            return -UnixEmulator.EINVAL;
        }
        long waitMillis = -1;
        if (timeval != null) {
            long seconds = timeval.getLong(0);
            int micros = timeval.getInt(8);
            if (seconds < 0 || micros < 0 || micros >= 1000000) {
                return -UnixEmulator.EINVAL;
            }
            waitMillis = TimeUnit.SECONDS.toMillis(seconds) + (micros + 999) / 1000;
        }
        return select(emulator, nfds, context.getPointerArg(1), context.getPointerArg(2), context.getPointerArg(3), waitMillis, null);
    }

    /**
     * That of the C library is this call since iOS 11.
     */
    private int pselect(Emulator<?> emulator, Arguments arguments) {
        int nfds = arguments.getInt(0);
        TimeSpec timeout = TimeSpec.createTimeSpec(emulator, arguments.getOptionalPointer(4));
        if (nfds < 0 || timeout != null && !timeout.isValid()) {
            return -UnixEmulator.EINVAL;
        }
        return select(emulator, nfds, arguments.getOptionalPointer(1), arguments.getOptionalPointer(2), arguments.getOptionalPointer(3), timeout == null ? -1 : timeout.toMillis(), arguments.getOptionalPointer(5));
    }

    /**
     * @param waitMillis -1 for no limit
     * @param mask       of the signals while it waits, null for that of the thread
     */
    private int select(Emulator<?> emulator, int nfds, Pointer readfds, Pointer writefds, Pointer exceptfds, long waitMillis, Pointer mask) {
        Selection selection = new Selection(nfds, readfds, writefds, exceptfds);
        if (log.isDebugEnabled()) {
            log.debug("select nfds={}, {}, waitMillis={}", nfds, selection, waitMillis);
        }
        if (!selection.isOpen()) {
            return -UnixEmulator.EBADF;
        }
        BooleanSupplier ready = () -> !selection.isOpen() || selection.isReady();
        IntSupplier call = () -> selection.isOpen() ? selection.finish() : -UnixEmulator.EBADF;
        if (mask != null) {
            return waitWithMask(emulator, new MaskedPollWaiter(getSignals(emulator), getCurrentThread(emulator), askInThread(emulator, ready), call, waitMillis), mask.getInt(0) & 0xffffffffL);
        }
        return waitForFiles(emulator, ready, call, waitMillis);
    }

    protected final int accept(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("accept sockfd={}, addr={}, addrlen={}", sockfd, addr, addrlen);
        }
        DarwinFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!file.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        SocketIO socket = (SocketIO) file;
        if (!socket.isListening()) {
            return socket.hasMessages() ? -UnixEmulator.EOPNOTSUPP : -UnixEmulator.EINVAL;
        }
        return waitToRead(emulator, socket, 0, socket::canAccept, 0, () -> { // SO_RCVTIMEO means nothing for it
            SocketIO connection = socket.accept(addr, addrlen);
            if (connection == null) {
                return socket.isListening() ? -UnixEmulator.EAGAIN : -UnixEmulator.ECONNABORTED; // another thread closed it
            }
            return addFileIO(connection);
        });
    }

    /**
     * @return 0, or a negative errno
     */
    private static int checkLocalSocket(int type, int protocol) {
        boolean known = (type == SocketIO.SOCK_STREAM || type == SocketIO.SOCK_DGRAM) && protocol == 0;
        return known ? 0 : -UnixEmulator.EPROTONOSUPPORT;
    }

    /**
     * socket for AF_UNIX
     */
    protected final int localSocket(Emulator<DarwinFileIO> emulator, int type, int protocol) {
        int ret = checkLocalSocket(type, protocol);
        return ret == 0 ? addFileIO(new LocalSocket(emulator, type == SocketIO.SOCK_DGRAM)) : ret;
    }

    protected final int socketpair(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int domain = context.getIntArg(0);
        int type = context.getIntArg(1);
        int protocol = context.getIntArg(2);
        Pointer sv = context.getPointerArg(3);
        if (log.isDebugEnabled()) {
            log.debug("socketpair domain={}, type={}, protocol={}, sv={}", domain, type, protocol, sv);
        }
        if (domain != SocketIO.AF_LOCAL) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        int ret = checkLocalSocket(type, protocol);
        if (ret != 0) {
            return ret;
        }
        LocalSocket[] pair = LocalSocket.createPair(emulator, type == SocketIO.SOCK_DGRAM);
        for (int i = 0; i < pair.length; i++) {
            sv.setInt(i * 4L, addFileIO(pair[i]));
        }
        return 0;
    }

    /**
     * @return the descriptors of the end to read from and of the one to write to
     */
    protected final int[] pipe(Emulator<?> emulator) {
        DarwinFileIO[] pipe = PipedFileIO.createPipe(emulator);
        int[] fds = {addFileIO(pipe[0]), addFileIO(pipe[1])};
        log.debug("pipe readfd={}, writefd={}", fds[0], fds[1]);
        return fds;
    }

    static final int AT_FDCWD = -2;
    private static final int AT_EACCESS = 0x10;
    private static final int AT_SYMLINK_NOFOLLOW = 0x20;
    private static final int AT_SYMLINK_FOLLOW = 0x40;
    private static final int AT_REMOVEDIR = 0x80;

    /**
     * @param dirfd where a path begins that is not absolute, AT_FDCWD or the descriptor of a directory
     * @return the path, or null with errno set
     */
    private String getPath(Emulator<DarwinFileIO> emulator, int dirfd, Pointer pathname) {
        return getPath(emulator, dirfd, AT_FDCWD, pathname);
    }

    /**
     * A call with a path.
     *
     * @param dirfd see {@link #getPath(Emulator, int, Pointer)}
     * @param index of the path in the arguments
     */
    protected final int withPath(Emulator<DarwinFileIO> emulator, int dirfd, int index, ToIntFunction<String> call) {
        String path = getPath(emulator, dirfd, emulator.getContext().getPointerArg(index));
        return path == null ? -1 : call.applyAsInt(path);
    }

    /**
     * A call with two paths.
     */
    private int withPaths(Emulator<DarwinFileIO> emulator, int dirfd, int index, int newDirfd, int newIndex, ToIntBiFunction<String, String> call) {
        return withPath(emulator, dirfd, index, path -> withPath(emulator, newDirfd, newIndex, newPath -> call.applyAsInt(path, newPath)));
    }

    @Override
    protected final boolean isDirectory(DarwinFileIO file) {
        return file instanceof DirectoryFileIO;
    }

    protected final int chdir(Emulator<DarwinFileIO> emulator) {
        return withPath(emulator, AT_FDCWD, 0, path -> chdir(emulator, lookup(emulator, path)));
    }

    protected final int fchdir(Emulator<DarwinFileIO> emulator) {
        return chdir(emulator, getFile(emulator.getContext().getIntArg(0)));
    }

    private FileResult<DarwinFileIO> getFile(int fd) {
        DarwinFileIO file = fdMap.get(fd);
        return file == null ? FileResult.failed(UnixEmulator.EBADF) : FileResult.success(file);
    }

    protected final int mkdir(Emulator<DarwinFileIO> emulator) {
        return mkdir(emulator, AT_FDCWD, 0);
    }

    protected final int mkdirat(Emulator<DarwinFileIO> emulator) {
        return mkdir(emulator, emulator.getContext().getIntArg(0), 1);
    }

    /**
     * @param index of the path in the arguments, as for the other calls
     */
    private int mkdir(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        int mode = emulator.getContext().getIntArg(index + 1);
        return withPath(emulator, dirfd, index, path -> logResult("mkdir path=" + path + ", mode=0" + Integer.toOctalString(mode), emulator.getFileSystem().mkdir(path, applyMask(mode & 0777))));
    }

    protected final int rmdir(Emulator<DarwinFileIO> emulator) {
        return rmdir(emulator, AT_FDCWD, 0);
    }

    private int rmdir(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        return withPath(emulator, dirfd, index, path -> logResult("rmdir path=" + path, emulator.getFileSystem().rmdir(path)));
    }

    protected final int unlink(Emulator<DarwinFileIO> emulator) {
        return unlink(emulator, AT_FDCWD, 0);
    }

    private int unlink(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        return withPath(emulator, dirfd, index, path -> logResult("unlink path=" + path, emulator.getFileSystem().unlink(path)));
    }

    protected final int unlinkat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        int flags = context.getIntArg(2);
        if ((flags & ~AT_REMOVEDIR) != 0) {
            return -UnixEmulator.EINVAL;
        }
        return flags == 0 ? unlink(emulator, dirfd, 1) : rmdir(emulator, dirfd, 1);
    }

    protected final int rename(Emulator<DarwinFileIO> emulator) {
        return rename(emulator, AT_FDCWD, 0, AT_FDCWD, 1);
    }

    protected final int renameat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return rename(emulator, context.getIntArg(0), 1, context.getIntArg(2), 3);
    }

    private int rename(Emulator<DarwinFileIO> emulator, int dirfd, int index, int newDirfd, int newIndex) {
        return withPaths(emulator, dirfd, index, newDirfd, newIndex,
                (oldPath, newPath) -> logResult("rename oldPath=" + oldPath + ", newPath=" + newPath, emulator.getFileSystem().rename(oldPath, newPath)));
    }

    /**
     * Unlike Linux Darwin follows a symbolic link here.
     */
    protected final int link(Emulator<DarwinFileIO> emulator) {
        return link(emulator, AT_FDCWD, 0, AT_FDCWD, 1, true);
    }

    protected final int linkat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(4);
        if ((flags & ~AT_SYMLINK_FOLLOW) != 0) {
            return -UnixEmulator.EINVAL;
        }
        return link(emulator, context.getIntArg(0), 1, context.getIntArg(2), 3, flags != 0);
    }

    private int link(Emulator<DarwinFileIO> emulator, int dirfd, int index, int newDirfd, int newIndex, boolean follow) {
        return withPaths(emulator, dirfd, index, newDirfd, newIndex,
                (path, newPath) -> logResult("link path=" + path + ", newPath=" + newPath + ", follow=" + follow, emulator.getFileSystem().link(path, newPath, follow)));
    }

    protected final int symlink(Emulator<DarwinFileIO> emulator) {
        return symlink(emulator, AT_FDCWD, 1);
    }

    protected final int symlinkat(Emulator<DarwinFileIO> emulator) {
        return symlink(emulator, emulator.getContext().getIntArg(1), 2);
    }

    private int symlink(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        Pointer pointer = emulator.getContext().getPointerArg(0);
        if (pointer == null) {
            return -UnixEmulator.EFAULT;
        }
        String target = pointer.getString(0);
        return withPath(emulator, dirfd, index, path -> logResult("symlink target=" + target + ", path=" + path, emulator.getFileSystem().symlink(target, path)));
    }

    @Override
    protected final int checkOpen(Emulator<DarwinFileIO> emulator, DarwinFileIO file, int oflags) {
        if ((oflags & IOConstants.O_DIRECTORY) != 0 && !isDirectory(file)) { // of a resolver, which does not look at the flags
            return UnixEmulator.ENOTDIR;
        }
        if (file instanceof FifoFileIO) {
            return ((FifoFileIO) file).isRefused() ? UnixEmulator.ENXIO : 0;
        }
        return file instanceof SimpleFileIO && file.getInode(emulator).isSocket() ? UnixEmulator.EOPNOTSUPP : 0;
    }

    /**
     * @param mode the permission bits when the call makes the file
     * @return the descriptor, or a negative errno
     */
    final int open(Emulator<DarwinFileIO> emulator, String pathname, int oflags, int mode) {
        if ((oflags & (IOConstants.O_SHLOCK | IOConstants.O_EXLOCK)) != 0) {
            return openLocked(emulator, pathname, oflags, mode);
        }
        int fd = open(emulator, pathname, oflags);
        if (fd == -1) {
            return -emulator.getMemory().getLastErrno();
        }
        setCloseOnExec(fd, (oflags & IOConstants.O_CLOEXEC) != 0);
        DarwinFileIO file = fdMap.get(fd);
        if (file instanceof FifoFileIO) {
            return waitToOpen(emulator, fd, ((FifoFileIO) file)::isOpen, () -> fd);
        }
        if ((oflags & (IOConstants.O_CREAT | IOConstants.O_TRUNC)) == 0) {
            return fd;
        }
        DarwinInode inode = file.getInode(emulator);
        if (inode == null) {
            return fd;
        }
        if ((oflags & IOConstants.O_CREAT) != 0) {
            inode.create(applyMask(mode & 0777));
        }
        if ((oflags & IOConstants.O_TRUNC) != 0) {
            inode.post(DarwinInode.NOTE_ATTRIB);
        }
        return fd;
    }

    /**
     * Locks the file as flock does, before it loses what is in it.
     */
    private int openLocked(Emulator<DarwinFileIO> emulator, String pathname, int oflags, int mode) {
        int fd = open(emulator, pathname, oflags & ~(IOConstants.O_SHLOCK | IOConstants.O_EXLOCK | IOConstants.O_TRUNC), mode);
        if (fd < 0) {
            return fd;
        }
        DarwinFileIO file = fdMap.get(fd);
        if (file.getInode(emulator) == null) {
            return fd;
        }
        boolean exclusive = (oflags & IOConstants.O_EXLOCK) != 0;
        BooleanSupplier unlocked = () -> locks.canLock(file, exclusive);
        if ((oflags & IOConstants.O_NONBLOCK) != 0 && !unlocked.getAsBoolean()) {
            removeFile(fd);
            return failWithoutWaiting(emulator);
        }
        return waitToOpen(emulator, fd, unlocked, () -> {
            locks.lock(file, exclusive);
            return (oflags & IOConstants.O_TRUNC) == 0 ? fd : ftruncate(emulator, fd, 0) == 0 ? fd : -emulator.getMemory().getLastErrno();
        });
    }

    @Override
    protected int fcntl(Emulator<?> emulator, int fd, int cmd, long arg) {
        DarwinFileIO file = fdMap.get(fd);
        if (file != null && locks.isCommand(cmd)) {
            return locks.fcntl(file, cmd, UnidbgPointer.pointer(emulator, arg));
        }
        if (file != null && getKernelVersion(emulator) >= 9) {
            switch (cmd) {
                case DarwinFileIO.F_SETCONFINED:
                    return guards.confine(file, (int) arg != 0);
                case DarwinFileIO.F_GETCONFINED:
                    return guards.isConfined(file) ? 1 : 0;
            }
        }
        return super.fcntl(emulator, fd, cmd, arg);
    }

    @Override
    protected final void onDescriptorClosed(DarwinFileIO file) {
        if (locks != null) {
            locks.onDescriptorClosed(file);
        }
    }

    @Override
    protected final void onClosed(DarwinFileIO file) {
        if (locks != null) {
            locks.onClosed(file);
            guards.onClosed(file);
        }
    }

    protected final int open_NOCANCEL(Emulator<DarwinFileIO> emulator) {
        return open(emulator, AT_FDCWD, 0);
    }

    protected final int openat(Emulator<DarwinFileIO> emulator) {
        return open(emulator, emulator.getContext().getIntArg(0), 1);
    }

    private int open(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        RegisterContext context = emulator.getContext();
        int oflags = context.getIntArg(index + 1);
        int mode = context.getIntArg(index + 2);
        return withPath(emulator, dirfd, index, path -> {
            int fd = open(emulator, path, oflags, mode);
            if (log.isDebugEnabled()) {
                log.debug("open path={}, oflags=0x{}, mode=0{}, fd={}, LR={}", path, Integer.toHexString(oflags), Integer.toOctalString(mode), fd, context.getLRPointer());
            }
            return fd;
        });
    }

    protected int getfsstat64(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer buf = context.getPointerArg(0);
        int bufSize = context.getIntArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("getfsstat64 buf={}, bufSize={}, flags=0x{}", buf, bufSize, Integer.toHexString(flags));
        }

        DarwinVolume[] volumes = DarwinVolume.values();
        if (buf == null) {
            return volumes.length;
        }

        buf.setSize(bufSize);
        int size = UnidbgStructure.calculateSize(StatFS.class);
        int count = Math.min(bufSize / size, volumes.length);
        for (int i = 0; i < count; i++) {
            volumes[i].stat(new StatFS(buf.share((long) i * size)));
        }
        if (verbose) {
            System.out.printf("getfsstat from %s%n", emulator.getContext().getLRPointer());
        }
        return count;
    }

    protected final int statfs64(Emulator<DarwinFileIO> emulator) {
        Pointer buf = emulator.getContext().getPointerArg(1);
        return withPath(emulator, AT_FDCWD, 0, path -> {
            FileResult<DarwinFileIO> result = lookup(emulator, path);
            if (log.isDebugEnabled()) {
                log.debug("statfs64 path={}, buf={}, result={}", path, buf, result);
            }
            return result.isSuccess() ? result.io.fstatfs(new StatFS(buf)) : -result.errno;
        });
    }

    protected final int fstatfs64(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer buf = context.getPointerArg(1);
        DarwinFileIO io = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("fstatfs64 fd={}, buf={}, io={}, LR={}", fd, buf, io, context.getLRPointer());
        }
        if (verbose) {
            System.out.printf("File fstatfs '%s' from %s%n", io, context.getLRPointer());
        }
        return io == null ? -UnixEmulator.EBADF : io.fstatfs(new StatFS(buf));
    }

    protected final int access(Emulator<DarwinFileIO> emulator) {
        int mode = emulator.getContext().getIntArg(1);
        return withPath(emulator, AT_FDCWD, 0, path -> access(emulator, path, mode, true));
    }

    protected final int faccessat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int mode = context.getIntArg(2);
        int flags = context.getIntArg(3);
        if ((flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        return withPath(emulator, context.getIntArg(0), 1, path -> access(emulator, path, mode, (flags & AT_SYMLINK_NOFOLLOW) == 0));
    }

    private static final int ACCESSX_DESCRIPTOR_SIZE = 16;

    /**
     * Asks about several files, or several times about one: a descriptor without a name is about the file of the one before.
     * The names are behind the descriptors.
     */
    protected final int accessx_np(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer descriptors = context.getPointerArg(0);
        int size = context.getIntArg(1);
        Pointer results = context.getPointerArg(2);
        int max = (size - 2) / ACCESSX_DESCRIPTOR_SIZE;
        if (max < 1 || descriptors.getInt(0) == 0) {
            return -UnixEmulator.EINVAL;
        }
        int count = max;
        for (int i = 0; i < count; i++) {
            int offset = descriptors.getInt((long) i * ACCESSX_DESCRIPTOR_SIZE);
            if (offset / ACCESSX_DESCRIPTOR_SIZE > max) {
                return -UnixEmulator.EINVAL;
            }
            if (offset != 0) {
                count = Math.min(count, offset / ACCESSX_DESCRIPTOR_SIZE);
            }
        }
        String path = null;
        for (int i = 0; i < count; i++) {
            Pointer descriptor = descriptors.share((long) i * ACCESSX_DESCRIPTOR_SIZE);
            int offset = descriptor.getInt(0);
            if (offset != 0) {
                path = getPath(emulator, descriptors.getString(offset));
            }
            int errno = -access(emulator, path, descriptor.getInt(4), true);
            if (errno == UnixEmulator.ELOOP) {
                return -errno;
            }
            results.setInt(i * 4L, errno == 0 ? 0 : DarwinErrno.fromLinux(errno));
        }
        return 0;
    }

    /**
     * @param address or a negative errno
     */
    protected final void returnAddress(Emulator<?> emulator, long address) {
        if (address < 0) {
            returnResult(emulator, (int) address);
        } else {
            emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, address);
        }
    }

    /**
     * The guest is root, who may read and write any file, but execute only one that somebody may.
     */
    final int access(Emulator<DarwinFileIO> emulator, String path, int mode, boolean follow) {
        FileResult<DarwinFileIO> result = lookup(emulator, path, follow);
        int errno = result.isSuccess() ? 0 : result.errno;
        if (errno == 0 && (mode & (DarwinFileIO.X_OK | DarwinFileIO._EXECUTE_OK)) != 0 && !(result.io instanceof DirectoryFileIO)) {
            DarwinInode inode = result.io.getInode(emulator);
            if (inode != null && inode.isNotExecutable()) {
                errno = UnixEmulator.EACCES;
            }
        }
        if (verbose) {
            System.out.printf("File access%s '%s' with mode=0x%x from %s%n", errno == 0 ? "" : " failed", path, mode, emulator.getContext().getLRPointer());
        }
        log.debug("access path={}, mode={}, follow={}, errno={}", path, mode, follow, errno);
        return -errno;
    }

    /**
     * What a call is for that takes a descriptor or a path before its other arguments.
     */
    protected static final class Target {
        private final String name; // for the log
        private final FileResult<DarwinFileIO> result;

        private Target(String name, FileResult<DarwinFileIO> result) {
            this.name = name;
            this.result = result;
        }
    }

    protected final Target toOpenFile(Emulator<DarwinFileIO> emulator) {
        int fd = emulator.getContext().getIntArg(0);
        return new Target("fd=" + fd, getFile(fd));
    }

    protected final Target toPath(Emulator<DarwinFileIO> emulator) {
        return toPath(emulator, AT_FDCWD, 0, true);
    }

    /**
     * That of a call whose options are to tell whether it follows a symbolic link.
     */
    private Target toPath(Emulator<DarwinFileIO> emulator, int dirfd, int index, boolean follow) {
        String path = getPath(emulator, dirfd, emulator.getContext().getPointerArg(index));
        return new Target("path=" + path + ", follow=" + follow, path == null ? FileResult.failed(emulator.getMemory().getLastErrno()) : lookup(emulator, path, follow));
    }

    /**
     * A call for what a file has besides its content.
     *
     * @param call for the log
     * @return what the function returns, or a negative errno
     */
    private static int callInode(Emulator<DarwinFileIO> emulator, Target target, String call, ToIntFunction<DarwinInode> function) {
        FileResult<DarwinFileIO> result = target.result;
        DarwinInode inode = result.isSuccess() ? result.io.getInode(emulator) : null;
        int ret = !result.isSuccess() ? -result.errno : inode == null ? -UnixEmulator.EINVAL : function.applyAsInt(inode); // a pipe has none
        if (ret < 0) {
            log.info("{}, {}, ret={}", call, target.name, ret);
        } else {
            log.debug("{}, {}, ret={}", call, target.name, ret);
        }
        return ret;
    }

    protected final int chmod(Emulator<DarwinFileIO> emulator, Target target) {
        return chmod(emulator, target, emulator.getContext().getIntArg(1));
    }

    private int chmod(Emulator<DarwinFileIO> emulator, Target target, int mode) {
        return callInode(emulator, target, "chmod mode=0" + Integer.toOctalString(mode), inode -> {
            inode.setMode(mode & 07777);
            return 0;
        });
    }

    protected final int fchmodat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int mode = context.getIntArg(2);
        return withFlags(context.getIntArg(3), follow -> chmod(emulator, toPath(emulator, context.getIntArg(0), 1, follow), mode));
    }

    /**
     * A call that only takes the flag not to follow a symbolic link.
     */
    static int withFlags(int flags, ToIntFunction<Boolean> call) {
        return (flags & ~AT_SYMLINK_NOFOLLOW) == 0 ? call.applyAsInt(flags == 0) : -UnixEmulator.EINVAL;
    }

    private static final int KAUTH_ID_NONE = -101; // to keep the owner or the group

    protected final int chmodx_np(Emulator<DarwinFileIO> emulator, Target target) {
        RegisterContext context = emulator.getContext();
        int uid = context.getIntArg(1);
        int gid = context.getIntArg(2);
        int mode = context.getIntArg(3);
        Pointer fsacl = context.getPointerArg(4);
        return callInode(emulator, target, "chmodx_np uid=" + uid + ", gid=" + gid + ", mode=0" + Integer.toOctalString(mode) + ", fsacl=" + fsacl, inode -> {
            if (uid != KAUTH_ID_NONE || gid != KAUTH_ID_NONE) {
                inode.setOwner(uid == KAUTH_ID_NONE ? -1 : uid, gid == KAUTH_ID_NONE ? -1 : gid);
            }
            if (mode != -1) {
                inode.setMode(mode & 07777);
            }
            return 0;
        });
    }

    protected final int chown(Emulator<DarwinFileIO> emulator, Target target) {
        return chown(emulator, target, 1);
    }

    protected final int lchown(Emulator<DarwinFileIO> emulator) {
        return chown(emulator, toPath(emulator, AT_FDCWD, 0, false), 1);
    }

    protected final int fchownat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return withFlags(context.getIntArg(4), follow -> chown(emulator, toPath(emulator, context.getIntArg(0), 1, follow), 2));
    }

    /**
     * @param index of the owner in the arguments
     */
    private int chown(Emulator<DarwinFileIO> emulator, Target target, int index) {
        RegisterContext context = emulator.getContext();
        int uid = context.getIntArg(index);
        int gid = context.getIntArg(index + 1);
        return callInode(emulator, target, "chown uid=" + uid + ", gid=" + gid, inode -> {
            inode.setOwner(uid, gid);
            return 0;
        });
    }

    protected final int getdirentriesattr(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        AttrList attrList = new AttrList(context.getPointerArg(1));
        Pointer buf = context.getPointerArg(2);
        int bufSize = context.getIntArg(3);
        Pointer count = context.getPointerArg(4);
        Pointer base = context.getPointerArg(5);
        Pointer state = context.getPointerArg(6);
        FileResult<DarwinFileIO> result = getFile(fd);
        int ret;
        if (!result.isSuccess()) {
            ret = -result.errno;
        } else if (!(result.io instanceof DirectoryFileIO) || (attrList.attributeSet.commonattr & DarwinFileIO.ATTR_CMN_RETURNED_ATTRS) != 0) {
            ret = -UnixEmulator.EINVAL;
        } else {
            DirectoryFileIO directory = (DirectoryFileIO) result.io;
            base.setInt(0, (int) directory.lseek(0, FileIO.SEEK_CUR));
            state.setInt(0, directory.getInode(emulator).getWriteState());
            ret = readEntries(emulator, directory, attrList.attributeSet, false, 4, buf, bufSize, count.getInt(0));
            if (ret >= 0) {
                count.setInt(0, ret);
                ret = directory.getNextPath() == null ? 1 : 0;
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("getdirentriesattr fd={}, attributes={}, bufSize={}, options=0x{}, count={}, ret={}", fd, attrList.attributeSet, bufSize,
                    Long.toHexString(context.getLongArg(7)), count.getInt(0), ret);
        }
        return ret;
    }

    private static final long FSOPT_PACK_INVAL_ATTRS = 0x8;
    private static final int REQUIRED_ATTRIBUTES = DarwinFileIO.ATTR_CMN_NAME | DarwinFileIO.ATTR_CMN_RETURNED_ATTRS;

    /**
     * What newer systems have for {@link #getdirentriesattr(Emulator)}.
     */
    protected final int getattrlistbulk(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        AttrList attrList = new AttrList(context.getPointerArg(1));
        Pointer buf = context.getPointerArg(2);
        int bufSize = context.getIntArg(3);
        FileResult<DarwinFileIO> result = getFile(fd);
        int ret;
        if (!result.isSuccess()) {
            ret = -result.errno;
        } else if (!(result.io instanceof DirectoryFileIO)) {
            ret = -UnixEmulator.ENOTDIR;
        } else if ((attrList.attributeSet.commonattr & REQUIRED_ATTRIBUTES) != REQUIRED_ATTRIBUTES) {
            ret = -UnixEmulator.EINVAL;
        } else {
            DirectoryFileIO directory = (DirectoryFileIO) result.io;
            ret = readEntries(emulator, directory, attrList.attributeSet, (context.getLongArg(4) & FSOPT_PACK_INVAL_ATTRS) != 0, 8, buf, bufSize, Integer.MAX_VALUE);
            if (ret == 0 && directory.getNextPath() != null) {
                ret = -UnixEmulator.ERANGE;
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("getattrlistbulk fd={}, attributes={}, bufSize={}, options=0x{}, ret={}", fd, attrList.attributeSet, bufSize,
                    Long.toHexString(context.getLongArg(4)), ret);
        }
        return ret;
    }

    /**
     * Reads what is next in a directory, together with the attributes.
     *
     * @param withError whether ATTR_CMN_ERROR is among the attributes that an entry has
     * @param alignment of the length of an entry
     * @return how many entries there are, or a negative errno
     */
    private int readEntries(Emulator<DarwinFileIO> emulator, DirectoryFileIO directory, AttributeSet set, boolean withError, int alignment, Pointer buf, int bufSize, int max) {
        int count = 0;
        int offset = 0;
        String path;
        while (count < max && (path = directory.getNextPath()) != null) {
            FileResult<DarwinFileIO> result = lookup(emulator, path, false);
            if (result.isSuccess()) {
                byte[] data = ((BaseDarwinFileIO) result.io).getAttributes(emulator, set, withError);
                if (data == null) {
                    return -UnixEmulator.EINVAL;
                }
                int length = (int) ARM.alignSize(data.length, alignment);
                if (offset + length > bufSize) {
                    break;
                }
                buf.write(offset, data, 0, data.length);
                buf.setInt(offset, length);
                offset += length;
                count++;
            } else {
                log.warn("A directory has {}, but there is no such file: errno={}", path, result.errno);
            }
            directory.skipEntry();
        }
        return count;
    }

    /**
     * The path of a file by its number.
     */
    protected final int fsgetpath(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer buf = context.getPointerArg(0);
        int bufSize = context.getIntArg(1);
        int device = context.getPointerArg(2).getInt(0);
        long number = context.getLongArg(3);
        DarwinVolume volume = DarwinVolume.of(device);
        String path = volume == null ? null : ((DarwinFileSystem) emulator.getFileSystem()).getPath(volume, number);
        log.debug("fsgetpath device=0x{}, number={}, bufSize={}, path={}", Integer.toHexString(device), number, bufSize, path);
        if (path == null) {
            return volume == null ? -DarwinSyscall.ENOTSUP : -UnixEmulator.ENOENT;
        }
        byte[] data = (path + '\0').getBytes(StandardCharsets.UTF_8);
        if (data.length > bufSize) {
            return -UnixEmulator.ENOSPC;
        }
        buf.write(0, data, 0, data.length);
        return data.length;
    }

    protected final int pathconf(Emulator<DarwinFileIO> emulator, Target target) {
        int name = emulator.getContext().getIntArg(1);
        int ret = target.result.isSuccess() ? target.result.io.getPathLimits().get(name) : -target.result.errno;
        log.debug("pathconf {}, name={}, ret={}", target.name, name, ret);
        return ret;
    }

    protected final int chflags(Emulator<DarwinFileIO> emulator, Target target) {
        int flags = emulator.getContext().getIntArg(1);
        return callInode(emulator, target, "chflags flags=0x" + Integer.toHexString(flags), inode -> {
            inode.setFlags(flags);
            return 0;
        });
    }

    protected final int utimes(Emulator<DarwinFileIO> emulator, Target target) {
        Pointer times = emulator.getContext().getPointerArg(1);
        FileTime now = FileTime.from(Instant.now());
        FileTime access = times == null ? now : getFileTime(emulator, times);
        FileTime modify = times == null ? now : getFileTime(emulator, times.share(emulator.getPointerSize() * 2L));
        return callInode(emulator, target, "utimes access=" + access + ", modify=" + modify, inode -> {
            inode.setTimes(access, modify);
            return 0;
        });
    }

    /**
     * @param time a struct timeval, whose microseconds are an int also in 64-bit code
     */
    private static FileTime getFileTime(Emulator<?> emulator, Pointer time) {
        long seconds = emulator.is64Bit() ? time.getLong(0) : time.getInt(0);
        int micros = time.getInt(emulator.getPointerSize());
        return FileTime.from(Instant.ofEpochSecond(seconds, TimeUnit.MICROSECONDS.toNanos(micros)));
    }

    /**
     * The target of a call for an extended attribute.
     *
     * @param index of the options in the arguments
     */
    protected final Target toXattrPath(Emulator<DarwinFileIO> emulator, int index) {
        return toPath(emulator, AT_FDCWD, 0, (emulator.getContext().getIntArg(index) & DarwinFileIO.XATTR_NOFOLLOW) == 0);
    }

    protected final int getxattr(Emulator<DarwinFileIO> emulator, Target target) {
        RegisterContext context = emulator.getContext();
        String name = context.getPointerArg(1).getString(0);
        Pointer value = context.getPointerArg(2);
        int size = context.getIntArg(3);
        int position = context.getIntArg(4);
        return callInode(emulator, target, "getxattr name=" + name + ", value=" + value + ", size=" + size + ", position=" + position, inode -> {
            if (position != 0) {
                return -UnixEmulator.EINVAL;
            }
            byte[] data = inode.getXattr(name);
            return data == null ? noAttribute(emulator) : copyAttribute(data, value, size);
        });
    }

    private static int noAttribute(Emulator<?> emulator) {
        emulator.getMemory().setErrno(UnixEmulator.ENOATTR);
        return -1;
    }

    /**
     * @param buffer null to ask for the size
     */
    private static int copyAttribute(byte[] data, Pointer buffer, int size) {
        if (buffer != null) {
            if (size < data.length) {
                return -UnixEmulator.ERANGE;
            }
            buffer.write(0, data, 0, data.length);
        }
        return data.length;
    }

    protected final int setxattr(Emulator<DarwinFileIO> emulator, Target target) {
        RegisterContext context = emulator.getContext();
        String name = context.getPointerArg(1).getString(0);
        Pointer value = context.getPointerArg(2);
        int size = context.getIntArg(3);
        int position = context.getIntArg(4);
        int options = context.getIntArg(5);
        return callInode(emulator, target, "setxattr name=" + name + ", value=" + value + ", size=" + size + ", position=" + position + ", options=0x" + Integer.toHexString(options), inode -> {
            if (position != 0) {
                return -UnixEmulator.EINVAL;
            }
            boolean exists = inode.getXattr(name) != null;
            if ((options & DarwinFileIO.XATTR_CREATE) != 0 && exists) {
                return -UnixEmulator.EEXIST;
            }
            if ((options & DarwinFileIO.XATTR_REPLACE) != 0 && !exists) {
                return noAttribute(emulator);
            }
            if (DarwinInode.FINDER_INFO.equals(name) && size != DarwinInode.FINDER_INFO_SIZE) {
                return -UnixEmulator.ERANGE;
            }
            inode.setXattr(name, value.getByteArray(0, size));
            return 0;
        });
    }

    protected final int removexattr(Emulator<DarwinFileIO> emulator, Target target) {
        String name = emulator.getContext().getPointerArg(1).getString(0);
        return callInode(emulator, target, "removexattr name=" + name, inode -> {
            if (inode.getXattr(name) == null) {
                return noAttribute(emulator);
            }
            inode.setXattr(name, null);
            return 0;
        });
    }

    protected final int listxattr(Emulator<DarwinFileIO> emulator, Target target) {
        RegisterContext context = emulator.getContext();
        Pointer namebuf = context.getPointerArg(1);
        int size = context.getIntArg(2);
        return callInode(emulator, target, "listxattr namebuf=" + namebuf + ", size=" + size, inode -> {
            StringBuilder names = new StringBuilder();
            for (String name : inode.getXattrNames()) {
                names.append(name).append('\0');
            }
            return copyAttribute(names.toString().getBytes(StandardCharsets.UTF_8), namebuf, size);
        });
    }

    protected final int readlink(Emulator<DarwinFileIO> emulator) {
        return readlink(emulator, AT_FDCWD, 0);
    }

    protected final int readlinkat(Emulator<DarwinFileIO> emulator) {
        return readlink(emulator, emulator.getContext().getIntArg(0), 1);
    }

    /**
     * Gives the target without a zero at the end, as much of it as fits.
     */
    private int readlink(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        RegisterContext context = emulator.getContext();
        Pointer buf = context.getPointerArg(index + 1);
        int bufSize = context.getIntArg(index + 2);
        return withPath(emulator, dirfd, index, path -> {
            String target = "/var/db/timezone/localtime".equals(path) ? "/var/db/timezone/zoneinfo/Asia/Shanghai" // the time zone
                    : emulator.getFileSystem().readLink(path);
            log.debug("readlink path={}, buf={}, bufSize={}, target={}", path, buf, bufSize, target);
            if (target == null) {
                FileResult<DarwinFileIO> result = lookup(emulator, path);
                return result.isSuccess() ? -UnixEmulator.EINVAL : -result.errno;
            }
            byte[] data = target.getBytes(StandardCharsets.UTF_8);
            int count = Math.min(data.length, bufSize);
            buf.write(0, data, 0, count);
            return count;
        });
    }

    private static final int FSOPT_NOFOLLOW = 0x1;

    protected final int getattrlist(Emulator<DarwinFileIO> emulator, Target target) {
        return callAttributes(emulator, "getattrlist", target, 1, DarwinFileIO::getattrlist);
    }

    protected final int getattrlistat(Emulator<DarwinFileIO> emulator) {
        return callAttributes(emulator, "getattrlistat", toAttributesPathAt(emulator), 2, DarwinFileIO::getattrlist);
    }

    protected final int setattrlist(Emulator<DarwinFileIO> emulator, Target target) {
        return callAttributes(emulator, "setattrlist", target, 1, DarwinFileIO::setattrlist);
    }

    protected final int setattrlistat(Emulator<DarwinFileIO> emulator) {
        return callAttributes(emulator, "setattrlistat", toAttributesPathAt(emulator), 2, DarwinFileIO::setattrlist);
    }

    private Target toAttributesPathAt(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return toPath(emulator, context.getIntArg(0), 1, (context.getIntArg(5) & FSOPT_NOFOLLOW) == 0);
    }

    /**
     * The path of getattrlist and setattrlist.
     */
    protected final Target toAttributesPath(Emulator<DarwinFileIO> emulator) {
        return toPath(emulator, AT_FDCWD, 0, (emulator.getContext().getIntArg(4) & FSOPT_NOFOLLOW) == 0);
    }

    private interface AttributesCall {
        int call(DarwinFileIO file, Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize);
    }

    /**
     * @param index of the list of attributes in the arguments
     */
    private static int callAttributes(Emulator<DarwinFileIO> emulator, String name, Target target, int index, AttributesCall call) {
        RegisterContext context = emulator.getContext();
        AttrList attrList = new AttrList(context.getPointerArg(index));
        UnidbgPointer attrBuf = context.getPointerArg(index + 1);
        int attrBufSize = context.getIntArg(index + 2);
        FileResult<DarwinFileIO> result = target.result;
        int ret = result.isSuccess() ? call.call(result.io, emulator, attrList, attrBuf, attrBufSize) : -result.errno;
        if (ret == -UnixEmulator.EINVAL) {
            log.info("{} {}, attributes={}, attrBufSize={}, ret={}", name, target.name, attrList.attributeSet, attrBufSize, ret);
        } else {
            log.debug("{} {}, attributes={}, attrBufSize={}, ret={}", name, target.name, attrList.attributeSet, attrBufSize, ret);
        }
        return ret;
    }

    protected final boolean host_statistics(Pointer request, MachMsgHeader header) {
        HostStatisticsRequest args = new HostStatisticsRequest(request);
        args.unpack();
        if (log.isDebugEnabled()) {
            log.debug("host_statistics args={}", args);
        }

        if (args.flavor == HostStatisticsRequest.HOST_VM_INFO) {
            int size = UnidbgStructure.calculateSize(VMStatistics.class);
            HostStatisticsReply reply = new HostStatisticsReply(request, size);
            reply.unpack();

            header.toReply(false, reply.size());

            reply.writeVMStatistics();
            reply.retCode = 0;
            reply.host_info_outCnt = size / 4;
            reply.pack();

            if (log.isDebugEnabled()) {
                log.debug("host_statistics HOST_VM_INFO reply={}", reply);
            }
            return true;
        }

        return false;
    }

    /**
     * Makes a request the reply that has a result and nothing else.
     *
     * @param retCode a KERN_*, or another one of the server
     */
    static int replyResult(Pointer request, MachMsgHeader header, int retCode) {
        MigReply reply = new MigReply(request);
        header.toReply(false, reply.size());
        reply.NDR.int_rep = 1; // NDR_INT_LITTLE_ENDIAN
        reply.retCode = retCode;
        reply.pack();
        return MACH_MSG_SUCCESS;
    }

    private static final int BOOTSTRAP_UNKNOWN_SERVICE = 1102;

    private static final String LOGGER = "com.apple.system.logger"; // is answered by the ids of its messages in handleMessage

    private Map<String, MachPort> services = new HashMap<>(); // of launchd
    private final Set<String> missingServices = new HashSet<>(); // that have been logged
    private DynamicStore dynamicStore;
    private final Telephony telephony = new Telephony();
    private final IdentifierService identifiers = new IdentifierService();

    /**
     * What the libraries of a firmware are told of the SIM and its network.
     */
    public final Telephony getTelephony() {
        return telephony;
    }

    /**
     * What the libraries of a firmware are told of the vendor of the app and for advertising.
     */
    public final IdentifierService getIdentifiers() {
        return identifiers;
    }

    /**
     * What SCDynamicStore reads and watches. Values that are to be other ones can be set before the process starts, or later.
     */
    public final DynamicStore getDynamicStore() {
        if (dynamicStore == null) {
            try {
                dynamicStore = NetworkConfiguration.createStore(getNetworkInterfaces());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return dynamicStore;
    }

    /**
     * @return the index of the interface with the way to other networks, and with the servers for names
     */
    public final int getPrimaryInterface() {
        NSDictionary network = (NSDictionary) getDynamicStore().get("State:/Network/Global/IPv4");
        return getInterfaceIndex(network.get("PrimaryInterface").toString());
    }

    private int getInterfaceIndex(String name) {
        try {
            return getNetworkInterfaces().stream().filter(networkInterface -> networkInterface.name.equals(name)).findFirst().orElseThrow(() -> new IllegalStateException(name)).index;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @return a service of launchd, null when there is none of the name
     */
    private MachPort findService(Emulator<?> emulator, String name) {
        int systemVersion = getKernelVersion(emulator);
        switch (name) {
            case LOGGER:
                return new MachPort(name);
            case NotificationCenter.SERVICE_NAME:
                return new MachPort(name, new NotificationCenter(this::getFirstState));
            case SecurityService.SERVICE_NAME:
                return new MachPort(name, new SecurityService(emulator.getFileSystem().getRootDir(), parseEntitlements(emulator), systemVersion));
            case SandboxService.SERVICE_NAME:
                return new MachPort(name, createSandbox(emulator));
            case TrustService.SERVICE_NAME:
                return new MachPort(name, new TrustService(systemVersion, isHostSystem(emulator)));
            case DynamicStore.SERVICE_NAME:
                return new MachPort(name, getDynamicStore());
            case NameServerService.SERVICE_NAME:
                return new MachPort(name, new NameServerService(getDynamicStore(), this::getInterfaceIndex, systemVersion));
            case CommCenterService.SERVICE_NAME: // only the libraries of a firmware ask this one and those below
                return new MachPort(name, new CommCenterService(telephony, registrySupplier));
            case CommCenterServer.SERVICE_NAME:
                return new MachPort(name, new CommCenterServer(telephony));
            case LsdServer.SERVICE_NAME:
                return new MachPort(name, new LsdServer(identifiers, typeDatabaseSupplier, systemVersion));
            case IdentifierService.SERVICE_NAME:
                return new MachPort(name, systemVersion < 10 ? new LsdService(identifiers, typeDatabaseSupplier) : identifiers);
            case CaptiveService.SERVICE_NAME:
                return new MachPort(name, new CaptiveService());
            case NetworkExtensionService.SERVICE_NAME:
                return new MachPort(name, new NetworkExtensionService(parseEntitlements(emulator), MachOLoader.getSdkVersion(((MachOLoader) emulator.getMemory()).executableModule.machO)));
            case RenderServer.SERVICE_NAME:
                return new MachPort(name, new RenderServer(systemVersion, () -> Utils.toUUID(((MachOModule) emulator.getMemory().findModule("QuartzCore")).getUUID())));
            case DisplayService.SERVICE_NAME:
                return new MachPort(name, new DisplayService(systemVersion));
            case TypeService.SERVICE_NAME:
                return new MachPort(name, systemVersion < 10 ? new LsdService(identifiers, typeDatabaseSupplier) : typeServiceSupplier.get());
            case AuthenticationService.SERVICE_NAME:
                return new MachPort(name, new AuthenticationService(systemVersion));
            case LocationService.SERVICE_NAME:
                return new MachPort(name, new LocationService(systemVersion));
            case PowerService.SERVICE_NAME:
                return new MachPort(name, new PowerService(registrySupplier, systemVersion));
            case CellularPolicyService.SERVICE_NAME:
                return new MachPort(name, new CellularPolicyService(systemVersion));
            case ProfileService.SERVICE_NAME:
                return new MachPort(name, new ProfileService());
            case GestaltService.SERVICE_NAME:
                return new MachPort(name, new GestaltService(parseEntitlements(emulator), registrySupplier, telephony));
            case HidService.SERVICE_NAME:
                return new MachPort(name, new HidService());
            case "com.apple.assertiond.processinfoservice":
            case "com.apple.backboard.hid.focus":
                return new MachPort(name, new SilentService(name));
            case WorkspaceService.SERVICE_NAME: {
                String identifier = identifierSupplier.get();
                return identifier == null ? null : new MachPort(name, new WorkspaceService(identifier, systemVersion, emulator.getThreadDispatcher()::detachMain));
            }
            case BoardService.SERVICE_NAME: { // which is asked for other things in another way until iOS 12
                String identifier = identifierSupplier.get();
                return identifier == null || systemVersion < 13 ? null : new MachPort(name, new BoardService(identifier, systemVersion, emulator.getThreadDispatcher()::detachMain));
            }
            case "PurpleSystemAppPort":
            case "PurpleWorkspacePort":
                return new MachPort(name, new EventService(emulator.getThreadDispatcher()::detachMain));
            default:
                return null;
        }
    }

    /**
     * @return what the daemons of the system have set as the state of a notification
     */
    private long getFirstState(String notification) {
        if (registrySupplier == null) {
            return 0;
        }
        switch (notification) {
            case "com.apple.system.notify.ipc_version":
                return NotificationCenter.VERSION_STATE;
            case "com.apple.system.powersources.percent":
                return new Battery(registrySupplier.get()).getPercentState();
            case "com.apple.system.powersources.timeremaining":
                return new Battery(registrySupplier.get()).getTimeState();
            default:
                return 0;
        }
    }

    final NSDictionary parseEntitlements(Emulator<?> emulator) {
        byte[] entitlements = getEntitlements(emulator);
        if (entitlements == null) {
            return new NSDictionary();
        }
        try {
            return (NSDictionary) PropertyListParser.parse(entitlements);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private MachPort lookUpService(Emulator<?> emulator, String serviceName) {
        MachPort service = services.computeIfAbsent(serviceName, name -> findService(emulator, name));
        if (service == null && missingServices.add(serviceName)) {
            log.info("No such service: {}", serviceName);
        }
        return service;
    }

    static final String BOOTSTRAP_NAME = "bootstrap"; // among the servicePorts

    /**
     * Has the bootstrap port lead to a launchd that talks to the libxpc of iOS 8 and later, and the port of IOKit to the
     * registry, which the library of a firmware asks the kernel for.
     */
    final void startServices(Emulator<DarwinFileIO> emulator) {
        registrySupplier = () -> getRegistry(emulator);
        typeServiceSupplier = () -> new TypeService(isHostSystem(emulator) ? "/System/Library/CoreServices/CoreTypes.bundle" : "/System/Library/CoreServices/MobileCoreTypes.bundle",
                getApp(emulator), getKernelVersion(emulator), bundle -> readInfo(emulator, bundle), path -> getMode(emulator, path));
        typeDatabaseSupplier = () -> getTypeDatabase(emulator);
        identifierSupplier = () -> getBundleIdentifier(emulator);
        addServicePorts(emulator);
    }

    private void addServicePorts(Emulator<?> emulator) {
        servicePorts.put(BOOTSTRAP_NAME, new MachPort(BOOTSTRAP_NAME, new Launchd(name -> lookUpService(emulator, name), name ->
                getKernelVersion(emulator) < 8 && name.equals(identifierSupplier.get()) ? EventService.createPort() : null)));
        servicePorts.put(IOKitServer.PORT_NAME, new MachPort(IOKitServer.PORT_NAME, new IOKitServer(registrySupplier)));
    }

    private Supplier<TypeService> typeServiceSupplier; // null without a firmware, as the next ones
    private Supplier<byte[]> typeDatabaseSupplier;
    private Supplier<String> identifierSupplier;

    /**
     * @return the bundle of the program, null when it is not an app
     */
    private String getApp(Emulator<DarwinFileIO> emulator) {
        String program = emulator.getProcessName(), folder = program.substring(0, program.lastIndexOf('/') + 1);
        String app = HostSystem.getApp(program);
        if (app != null || isHostSystem(emulator)) {
            return app;
        }
        return folder.endsWith(".app/") && lookup(emulator, folder + "Info.plist").isSuccess() ? folder.substring(0, folder.length() - 1) : null;
    }

    private byte[] readInfo(Emulator<DarwinFileIO> emulator, String bundle) {
        return readFile(emulator, bundle + (HostSystem.getApp(emulator.getProcessName()) == null ? "/Info.plist" : "/Contents/Info.plist"));
    }

    /**
     * @return the CFBundleIdentifier of the app, null when the program is not one
     */
    private String getBundleIdentifier(Emulator<DarwinFileIO> emulator) {
        String app = getApp(emulator);
        try {
            return app == null ? null : ((NSDictionary) PropertyListParser.parse(readInfo(emulator, app))).get("CFBundleIdentifier").toString();
        } catch (Exception e) {
            throw new IllegalStateException(app, e);
        }
    }

    private byte[] typeDatabase; // which takes a second emulator to make, and an app asks for it twice

    private byte[] getTypeDatabase(Emulator<DarwinFileIO> emulator) {
        if (typeDatabase == null) {
            String app = getApp(emulator);
            typeDatabase = TypeDatabase.create(((MachOLoader) emulator.getMemory()).firmware, app, app == null ? null : readInfo(emulator, app));
        }
        return typeDatabase;
    }

    /**
     * @return the st_mode of a file, and of a symbolic link that of itself
     */
    private int getMode(Emulator<DarwinFileIO> emulator, String path) {
        Stat64 stat = new Stat64(new byte[STAT_SIZE]);
        lookup(emulator, path, false).io.fstat(emulator, stat);
        return stat.st_mode;
    }

    private static final int STAT_SIZE = 0x90;

    private Registry registry;
    private Supplier<Registry> registrySupplier;

    private Registry getRegistry(Emulator<DarwinFileIO> emulator) {
        if (registry == null) {
            if (isHostSystem(emulator)) {
                registry = HostRegistry.read();
            } else {
                registry = new Registry(path -> readFile(emulator, path));
                registry.getRoot().getProperties().put("IOKitBuildVersion", getKernelVersion());
            }
        }
        return registry;
    }

    /**
     * @return the content of a file that the guest could open too
     */
    private byte[] readFile(Emulator<DarwinFileIO> emulator, String path) {
        DarwinFileIO file = resolve(emulator, path, IOConstants.O_RDONLY).io;
        MemoryBlock block = emulator.getMemory().malloc(READ_SIZE, true);
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        int count;
        while ((count = file.read(emulator.getBackend(), block.getPointer(), READ_SIZE)) > 0) {
            content.write(block.getPointer().getByteArray(0, count), 0, count);
        }
        file.close();
        block.free();
        return content.toByteArray();
    }

    private static final int READ_SIZE = 0x100000;

    final int vm_remap(Emulator<?> emulator, Pointer request, MachMsgHeader header) {
        VmRemapRequest args = new VmRemapRequest(request);
        args.unpack();
        log.debug("vm_remap args={}", args);
        boolean anywhere = args.anywhere == MachO.VM_FLAGS_ANYWHERE;
        if (!anywhere && args.anywhere != MachO.VM_FLAGS_OVERWRITE && args.anywhere != MachO.VM_FLAGS_FIXED || anywhere && args.copy != 0 || args.mask != 0) {
            throw new UnsupportedOperationException("vm_remap " + args);
        }
        MachOLoader loader = (MachOLoader) emulator.getMemory();
        int prot;
        if (anywhere) {
            long size = ARM.alignSize(args.size, emulator.getPageSize());
            args.target_address = loader.mapAgain(args.getSourceAddress(), size);
            if (args.target_address == 0) {
                return replyResult(request, header, Mach.KERN_INVALID_ADDRESS);
            }
            prot = loader.getCommonProtection(args.target_address, size);
        } else {
            prot = loader.remap(args.target_address, args.getSourceAddress(), args.size);
        }

        VmRemapReply reply = new VmRemapReply(request);
        header.toReply(false, reply.size());
        reply.NDR = args.NDR;
        reply.retCode = Mach.KERN_SUCCESS;
        reply.target_address1 = (int) args.target_address;
        reply.target_address2 = (int) (args.target_address >> 32);
        reply.cur_protection = prot;
        reply.max_protection = new MemoryRegions(emulator).getMaxProtection(args.target_address, args.size);
        reply.pack();
        return MACH_MSG_SUCCESS;
    }

    final int vproc_mig_look_up2(Emulator<?> emulator, Pointer request, MachMsgHeader header) {
        VprocMigLookupRequest args = new VprocMigLookupRequest(request);
        args.unpack();
        String serviceName = args.getServiceName();
        if (log.isDebugEnabled()) {
            log.debug("vproc_mig_look_up2 args={}, serviceName={}", args, serviceName);
        }

        if ("cy:com.saurik.substrated".equals(serviceName)) {
            return -1;
        }
        MachPort service = lookUpService(emulator, serviceName);
        if (service == null) {
            return replyResult(request, header, BOOTSTRAP_UNKNOWN_SERVICE);
        }

        VprocMigLookupReply reply = new VprocMigLookupReply(request);
        reply.unpack();

        header.toReply(true, reply.size());

        reply.body.msgh_descriptor_count = 1;
        reply.sp.setSendRight(ports.copyOut(service.makeSend()));
        reply.pack();

        log.debug("vproc_mig_look_up2 reply={}", reply);
        return MACH_MSG_SUCCESS;
    }

    Map<String, MachPort> servicePorts = new HashMap<>();

    /**
     * @return the name of the port of an object of the kernel, for which there is one reference more
     */
    final int getServicePort(String serviceName) {
        return ports.copyOut(getPort(serviceName).makeSend());
    }

    private MachPort getPort(String serviceName) {
        return servicePorts.computeIfAbsent(serviceName, MachPort::new);
    }

    protected String executableBundlePath;

    public void setExecutableBundlePath(String executableBundlePath) {
        this.executableBundlePath = executableBundlePath;
    }

    private int threadId;

    /**
     * @return the id of the thread that runs, 0 for the main one
     */
    public static int getThreadId(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return task == null || task.isMainThread() ? 0 : task.getId();
    }

    protected final int incrementThreadId(Emulator<?> emulator) {
        if (threadId == 0) {
            threadId = emulator.getPid();
        }
        return (++threadId) & 0xffff;
    }

    private Signals signals;

    @Override
    protected final Signals getSignals(Emulator<?> emulator) {
        if (signals == null) {
            signals = new Signals(emulator, () -> abort(emulator));
        }
        return signals;
    }

    /**
     * Also tells the kqueues, whatever the process does with the signal. One for a thread they do not get.
     *
     * @return whether a handler is to run
     */
    final boolean sendToProcess(Emulator<?> emulator, int sig) {
        return sendToProcess(emulator, Signals.createInfo(sig, emulator.getPid(), 0)); // getuid gives 0 too
    }

    /**
     * @param info the siginfo
     */
    private boolean sendToProcess(Emulator<?> emulator, byte[] info) {
        int sig = info[0];
        fdMap.values().stream().filter(KQueue.class::isInstance).distinct().forEach(file -> ((KQueue) file).onSignal(sig));
        if (workqueue != null) {
            workqueue.onSignal(sig);
        }
        return getSignals(emulator).sendToProcess(info);
    }

    PortSpace ports = new PortSpace();
    MachPort taskPort = createTaskPort();

    private static MachPort createTaskPort() {
        return new MachPort("task");
    }

    private Map<Integer, ThreadPort> threadPorts = new HashMap<>(); // by the id of the thread

    static final String SYSTEM_CLOCK_NAME = "system clock"; // among the servicePorts

    private MachMessenger messenger;

    protected final MachMessenger getMessenger(Emulator<?> emulator) {
        if (messenger == null) {
            messenger = new MachMessenger(emulator, ports, taskPort, emulator.is64Bit() ? new TaskRequests(emulator, new TaskSource(emulator, this)) : null, (message, request) -> handleMessage(emulator, message, request));
        }
        return messenger;
    }

    /**
     * Answers a message to the kernel or to a service.
     *
     * @param message the header with the request, which the reply takes the place of
     * @param request has the rights that came with it
     * @return MACH_MSG_SUCCESS, or what mach_msg returns in place of a reply
     */
    abstract int handleMessage(Emulator<?> emulator, UnidbgPointer message, MachMessage request);

    /**
     * @param tid 0 for the main thread
     * @return its port, which is made for a new thread
     */
    final ThreadPort findThreadPort(int tid) {
        return threadPorts.computeIfAbsent(tid, ThreadPort::new);
    }

    /**
     * @return the name of the port of a thread, for which there is one reference more
     */
    final int getThreadPort(int tid) {
        return ports.copyOut(findThreadPort(tid).makeSend());
    }

    /**
     * @return the port of the thread that runs
     */
    final ThreadPort getCurrentThreadPort(Emulator<?> emulator) {
        return findThreadPort(getThreadId(emulator));
    }

    /**
     * @return the name of the port of the thread that runs
     */
    public final int thread_self_trap(Emulator<?> emulator) {
        int port = getThreadPort(getThreadId(emulator));
        log.debug("thread_self_trap port=0x{}", Integer.toHexString(port));
        return port;
    }

    private Map<Integer, Integer> lockOwners = new HashMap<>(); // the port of a thread by its id

    /**
     * @return the port of the thread that runs, which stands for it where it waits
     */
    final int getLockOwner(Emulator<?> emulator) {
        return lockOwners.computeIfAbsent(getThreadId(emulator), this::getThreadPort);
    }

    protected final int pthread_kill(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int threadPort = context.getIntArg(0);
        int sig = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("pthread_kill threadPort={}, sig={}", threadPort, sig);
        }
        Signals signals = getSignals(emulator);
        MachPort port = ports.getPort(threadPort);
        Task thread = port instanceof ThreadPort ? signals.getThread(((ThreadPort) port).getThreadId()) : null;
        if (thread == null) {
            return -UnixEmulator.ESRCH;
        }
        if (!Signals.isValid(sig)) {
            return -UnixEmulator.EINVAL;
        }
        return handleSignal(sig != 0 && signals.send(thread, sig));
    }

    ThreadCancellation cancellation = new ThreadCancellation(NAMES);

    /**
     * What pthread_cancel does.
     */
    private int pthread_markcancel(Emulator<?> emulator, Arguments arguments) {
        MachPort port = ports.getPort(arguments.getInt(0));
        int tid = port instanceof ThreadPort ? ((ThreadPort) port).getThreadId() : -1;
        Task thread = tid == -1 ? null : getSignals(emulator).getThread(tid);
        if (thread == null) {
            return -UnixEmulator.ESRCH;
        }
        cancellation.mark(tid, thread);
        return 0;
    }

    protected final int _semaphore_wait_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int port = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("_semaphore_wait_trap port={}, LR={}", port, context.getLRPointer());
            createBreaker(emulator).debug("_semaphore_wait_trap port=" + port);
        }
        int result = checkSemaphore(port);
        return result == Mach.KERN_SUCCESS ? waitForSemaphore(emulator, port) : result;
    }

    /**
     * Waits without a limit.
     *
     * @param port of a semaphore
     */
    final int waitForSemaphore(Emulator<?> emulator, int port) {
        return waitForSemaphore(emulator, getSemaphore(port), -1);
    }

    protected final int semaphore_timedwait_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int port = context.getIntArg(0);
        long sec = context.getIntArg(1) & 0xffffffffL;
        int nsec = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("semaphore_timedwait_trap port={}, sec={}, nsec={}, LR={}", port, sec, nsec, context.getLRPointer());
        }
        int result = checkSemaphore(port);
        return result == Mach.KERN_SUCCESS ? waitForSemaphore(emulator, getSemaphore(port), toMillis(sec, nsec)) : result;
    }

    /**
     * @return its name
     */
    protected final int createSemaphore(int value) {
        return ports.copyOut(new SemaphorePort(value).makeSend());
    }

    /**
     * vm_allocate and vm_map without VM_FLAGS_ANYWHERE: realloc tries it first, to have more memory behind a large block.
     *
     * @param address where the address is, which becomes that of the first page
     */
    protected final int allocateAt(Emulator<?> emulator, Pointer address, long start, long size, int flags, int prot) {
        long begin = start - start % emulator.getPageSize();
        long length = ARM.alignSize(size, emulator.getPageSize()); // even if that ends before the range does
        boolean allocated = ((MachOLoader) emulator.getMemory()).allocateAt(begin, length, prot, (flags & MachO.VM_FLAGS_OVERWRITE) != 0);
        if (log.isDebugEnabled()) {
            log.debug("allocateAt start=0x{}, size=0x{}, flags=0x{}, prot={}, allocated={}", Long.toHexString(start), Long.toHexString(size), Integer.toHexString(flags), prot, allocated);
        }
        if (!allocated) {
            return Mach.KERN_NO_SPACE;
        }
        address.setPointer(0, UnidbgPointer.pointer(emulator, begin));
        return Mach.KERN_SUCCESS;
    }

    /**
     * @return a KERN_*, KERN_SUCCESS only for the name of a semaphore
     */
    final int checkSemaphore(int name) {
        int result = ports.checkSend(name);
        return result == Mach.KERN_SUCCESS && !(ports.getPort(name) instanceof SemaphorePort) ? Mach.KERN_INVALID_ARGUMENT : result;
    }

    final SemaphorePort getSemaphore(int name) {
        return (SemaphorePort) ports.getPort(name);
    }

    protected final int signalSemaphore(int name) {
        int result = checkSemaphore(name);
        if (result == Mach.KERN_SUCCESS) {
            getSemaphore(name).signal();
        }
        return result;
    }

    /**
     * @return not less, as no wait may end early
     */
    static long toMillis(long sec, long nsec) {
        return TimeUnit.SECONDS.toMillis(sec) + TimeUnit.NANOSECONDS.toMillis(nsec + TimeUnit.MILLISECONDS.toNanos(1) - 1);
    }

    /**
     * @param waitMillis negative to wait without a limit
     */
    final int waitForSemaphore(Emulator<?> emulator, SemaphorePort semaphore, long waitMillis) {
        return waitForSemaphore(emulator, semaphore, waitMillis, Mach.KERN_OPERATION_TIMED_OUT, Mach.KERN_TERMINATED, Mach.KERN_ABORTED);
    }

    private int waitForSemaphore(Emulator<?> emulator, SemaphorePort semaphore, long waitMillis, int emptyResult, int goneResult, int interruptedResult) {
        SemaphorePort.Wait wait = semaphore.new Wait();
        IntSupplier call = () -> wait.finish(emptyResult, goneResult);
        return waitFor(emulator, new PollWaiter(wait::isOver, call, waitMillis, () -> interruptedResult));
    }

    protected final int semwait_signal(Emulator<?> emulator, int cond_sem, int mutex_sem, int timeout, int relative, long tv_sec, int tv_nsec) {
        if (log.isDebugEnabled()) {
            log.debug("semwait_signal cond_sem={}, mutex_sem={}, timeout={}, relative={}, tv_sec={}, tv_nsec={}", cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec);
        }
        if (checkSemaphore(cond_sem) != Mach.KERN_SUCCESS || mutex_sem != 0 && signalSemaphore(mutex_sem) != Mach.KERN_SUCCESS) {
            return -UnixEmulator.EINVAL;
        }
        long waitMillis = toMillis(tv_sec, tv_nsec);
        if (timeout == 0) {
            waitMillis = -1;
        } else if (relative == 0) {
            waitMillis = Math.max(waitMillis - currentTimeMillis(), 0);
        }
        return waitForSemaphore(emulator, getSemaphore(cond_sem), waitMillis, -UnixEmulator.ETIMEDOUT, -UnixEmulator.EINVAL, -UnixEmulator.EINTR);
    }

    protected int disable_threadsignal(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("disable_threadsignal status={}", status);
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task == emulator.getThreadDispatcher().getRunningTask() &&
                !task.getSignalTaskList().isEmpty()) {
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        return 0;
    }

    protected final int sigpending(Emulator<?> emulator) {
        Pointer set = emulator.getContext().getPointerArg(0);
        Signals signals = getSignals(emulator);
        long pending = signals.getPendingMask(getCurrentThread(emulator));
        if (log.isDebugEnabled()) {
            log.debug("sigpending set={}, pending=0x{}", set, Long.toHexString(pending));
        }
        set.setInt(0, (int) pending);
        return 0;
    }

    protected final int sigwait(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer set = context.getPointerArg(0);
        Pointer sig = context.getPointerArg(1);
        long mask = getMask(set);
        if (log.isDebugEnabled()) {
            log.debug("sigwait set={}, sig={}, LR={}", new UnixSigSet(mask), sig, context.getLRPointer());
        }
        if (mask == 0) {
            return -UnixEmulator.EINVAL;
        }
        Signals signals = getSignals(emulator);
        for (Task thread : signals.getThreads()) { // also one that waits for another thread
            int signum = signals.take(thread, mask);
            if (signum != 0) {
                sig.setInt(0, signum);
                return 0;
            }
        }
        if (emulator.getThreadDispatcher().getTaskCount() > 1) { // else none can come
            Task thread = getCurrentThread(emulator);
            int[] taken = new int[1];
            BooleanSupplier ready = () -> taken[0] != 0 || (taken[0] = signals.take(thread, mask)) != 0;
            return waitWithMask(emulator, new SignalWaiter(signals, thread, new UnixSigSet(mask), ready, () -> {
                sig.setInt(0, taken[0]);
                return 0;
            }), ~mask);
        }
        log.info("sigwait set={}, sig={}, LR={}", new UnixSigSet(mask), sig, context.getLRPointer());
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("sigwait");
        }
        return 0;
    }

    /**
     * Waits for a signal with another mask.
     */
    protected final int sigsuspend(Emulator<?> emulator) {
        long mask = emulator.getContext().getIntArg(0) & 0xffffffffL;
        if (log.isDebugEnabled()) {
            log.debug("sigsuspend mask={}, LR={}", new UnixSigSet(mask), emulator.getContext().getLRPointer());
        }
        return waitWithMask(emulator, new MaskedPollWaiter(getSignals(emulator), getCurrentThread(emulator), () -> false, () -> -UnixEmulator.EINTR, -1), mask);
    }

    protected final int kill(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int sig = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("kill pid={}, sig={}", pid, sig);
        }
        if (!Signals.isValid(sig)) {
            return -UnixEmulator.EINVAL;
        }
        byte[] info = Signals.createInfo(sig, emulator.getPid(), credentials.getUid());
        return sendToProcesses(emulator, processIds, pid, true, sig == 0 ? null : () -> sendToProcess(emulator, info)); // the library calls it as POSIX has it
    }

    @Override
    protected int sigaction(Emulator<?> emulator, int signum, Pointer act, Pointer oldact) {
        SigAction action = act == null ? null : new SigAction(emulator, act);
        SigAction lastAction = getSignals(emulator).getAction(signum);
        if (log.isDebugEnabled()) {
            log.debug("sigaction signum={}, action={}, lastAction={}", signum, action, lastAction);
        }
        if (action != null) { // else it only asks
            getSignals(emulator).setAction(signum, action);
        }
        if (oldact != null) {
            if (lastAction == null) {
                oldact.write(0, new byte[emulator.getPointerSize() + 8], 0, emulator.getPointerSize() + 8); // SIG_DFL
            } else {
                lastAction.write(emulator, oldact);
            }
        }
        return 0;
    }

    // https://github.com/lunixbochs/usercorn/blob/master/go/kernel/mach/thread.go
    protected int thread_selfid(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        if (task != null) {
            if (task.isMainThread()) {
                return emulator.getPid();
            } else if (task instanceof ThreadTask) {
                ThreadTask thread = (ThreadTask) task;
                return thread.getId();
            }
        }
        log.debug("thread_selfid");
        return 1;
    }

    private static final int SIG_BLOCK = 1; /* block specified signal set */
    private static final int SIG_UNBLOCK = 2; /* unblock specified signal set */
    private static final int SIG_SETMASK = 3; /* set specified signal set */

    protected final int pthread_sigmask(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return changeMask(emulator, context.getIntArg(0), context.getPointerArg(1), context.getPointerArg(2), Collections.singleton(getCurrentThread(emulator)));
    }

    /**
     * Changes the mask of every thread.
     */
    @Override
    protected final int sigprocmask(Emulator<?> emulator, int how, Pointer set, Pointer oldset) {
        return changeMask(emulator, how, set, oldset, getSignals(emulator).getThreads());
    }

    private int changeMask(Emulator<?> emulator, int how, Pointer set, Pointer oldset, Collection<Task> threads) {
        Signals signals = getSignals(emulator);
        long old = signals.getMask(getCurrentThread(emulator));
        if (log.isDebugEnabled()) {
            log.debug("changeMask how={}, set={}, oldset={}, old=0x{}, threads={}, LR={}", how, set, oldset, Long.toHexString(old), threads, emulator.getContext().getLRPointer());
        }
        if (set != null && (how < SIG_BLOCK || how > SIG_SETMASK)) {
            return -UnixEmulator.EINVAL;
        }
        boolean handled = false;
        if (set != null) {
            long mask = getMask(set);
            for (Task thread : threads) {
                handled |= signals.setMask(thread, changeMask(signals.getMask(thread), how, mask));
            }
        }
        if (oldset != null) {
            oldset.setInt(0, (int) old);
        }
        return handleSignal(handled);
    }

    private static long changeMask(long former, int how, long mask) {
        return how == SIG_BLOCK ? former | mask : how == SIG_UNBLOCK ? former & ~mask : mask;
    }

    private static long getMask(Pointer set) {
        return set.getInt(0) & 0xffffffffL;
    }

    /**
     * The network interfaces that native code sees with getifaddrs, ioctl and lookups of routes. Override this to give others.
     */
    public List<DarwinInterface> getNetworkInterfaces() throws IOException {
        return DarwinInterface.getDefaults();
    }

    private static final int CONNECT_FLAGS = 0x7; // CONNECT_RESUME_ON_READ_WRITE, CONNECT_DATA_IDEMPOTENT and CONNECT_DATA_AUTHENTICATED

    /**
     * A connect that can also bind the socket. The interface to use means nothing here. Since iOS 9 it takes the addresses in a
     * struct sa_endpoints, and has flags where the address to connect to was before.
     */
    protected final int connectx(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer endpoints = context.getPointerArg(1);
        if (endpoints != null && (context.getLongArg(3) & ~CONNECT_FLAGS) == 0) {
            int flags = context.getIntArg(3);
            Pointer iov = context.getPointerArg(4);
            if (flags != 0 || iov != null) {
                throw new UnsupportedOperationException("connectx with data for the first packet: flags=0x" + Integer.toHexString(flags) + ", iov=" + iov + ", iovcnt=" + context.getIntArg(5));
            }
            return connectx(emulator, sockfd, endpoints.getPointer(8), endpoints.getInt(16), endpoints.getPointer(24), endpoints.getInt(32), context.getPointerArg(7));
        }
        return connectx(emulator, sockfd, endpoints, context.getIntArg(2), context.getPointerArg(3), context.getIntArg(4), context.getPointerArg(7));
    }

    private int connectx(Emulator<?> emulator, int sockfd, Pointer src, int srclen, Pointer dst, int dstlen, Pointer connection) {
        if (log.isDebugEnabled()) {
            log.debug("connectx sockfd={}, src={}, srclen={}, dst={}, dstlen={}, connection={}, LR={}", sockfd, src, srclen, dst, dstlen, connection, emulator.getContext().getLRPointer());
        }
        DarwinFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (dst == null) {
            return -UnixEmulator.EINVAL;
        }
        if (dstlen > (dst.getByte(0) & 0xff)) {
            throw new UnsupportedOperationException(Inspector.inspectString(dst.getByteArray(0, dstlen), "connectx to more than one address"));
        }
        if (connection != null) {
            connection.setInt(0, 1); // the only one of the socket, also when the call has yet to wait for it
        }
        int result = src == null ? 0 : file.bind(src, srclen);
        if (result == 0) {
            result = connect(emulator, file, dst, dstlen);
        }
        if (connection != null && result != 0 && result != -UnixEmulator.EINPROGRESS) {
            connection.setInt(0, 0);
        }
        return result;
    }

    /**
     * @param protectionClass for a file that the call makes, which has that of the directory when there is no such class
     */
    final int openProtected(Emulator<DarwinFileIO> emulator, String path, int flags, int protectionClass, int mode) {
        boolean creates = (flags & IOConstants.O_CREAT) != 0 && !((DarwinFileSystem) emulator.getFileSystem()).exists(path);
        int fd = open(emulator, path, flags, mode);
        if (fd >= 0 && creates && protectionClass > 0 && protectionClass <= DarwinFileIO.PROTECTION_CLASS_F) {
            fdMap.get(fd).fcntl(emulator, DarwinFileIO.F_SETPROTECTIONCLASS, protectionClass);
        }
        return fd;
    }

    protected final int kqueue(Emulator<?> emulator) {
        KQueue queue = new KQueue(emulator, fdMap, getMessenger(emulator), getKernelVersion(emulator) >= 10);
        log.debug("kqueue {}", queue);
        return addFileIO(queue);
    }

    /**
     * @return the major version of the iOS whose kernel it is: that of the libraries, whatever version the target is told
     */
    public static int getKernelVersion(Emulator<?> emulator) {
        return ((MachOLoader) emulator.getMemory()).getLibraryVersion();
    }

    /**
     * @param timeout null to wait without a limit
     */
    protected final int kevent(Emulator<?> emulator, int kq, Pointer changelist, int nchanges, Pointer eventlist, int nevents, KEventFormat format, TimeSpec timeout) {
        if (log.isDebugEnabled()) {
            log.debug("kevent kq={}, changelist={}, nchanges={}, eventlist={}, nevents={}, format={}, timeout={}, LR={}", kq, changelist, nchanges, eventlist, nevents, format, timeout, emulator.getContext().getLRPointer());
        }
        if (timeout != null && !timeout.isValid()) {
            return -UnixEmulator.EINVAL;
        }
        long waitMillis = -1;
        if (timeout != null) {
            long nanos = timeout.toNanos();
            waitMillis = TimeUnit.NANOSECONDS.toMillis(nanos) + (nanos % 1000000 == 0 ? 0 : 1);
        }
        return kevent(emulator, kq, changelist, nchanges, eventlist, nevents, format, null, false, waitMillis);
    }

    /**
     * @param area       where the messages go that come with events, null when these cannot have any without a buffer
     * @param errorsOnly whether only the changes that failed are to be told
     * @param waitMillis negative to wait without a limit
     */
    final int kevent(Emulator<?> emulator, int kq, Pointer changelist, int nchanges, Pointer eventlist, int nevents, KEventFormat format, MessageArea area, boolean errorsOnly, long waitMillis) {
        DarwinFileIO file = fdMap.get(kq);
        if (!(file instanceof KQueue)) {
            return -UnixEmulator.EBADF;
        }
        KQueue queue = (KQueue) file;
        if (queue.isForOther(format)) {
            return -UnixEmulator.EINVAL;
        }
        int ret = queue.change(changelist, nchanges, eventlist, nevents);
        if (ret != 0 || nevents == 0 || errorsOnly) {
            return ret;
        }
        return waitForFiles(emulator, () -> queue.isClosed() || queue.canRead(),
                () -> queue.isClosed() ? -UnixEmulator.EBADF : queue.getEvents(eventlist, nevents, area), waitMillis);
    }

    private UnidbgPointer thread_start;
    protected int pthreadSize;

    protected int bsdthread_register(UnidbgPointer thread_start, int pthreadSize) {
        this.thread_start = thread_start;
        this.pthreadSize = pthreadSize;
        return 0;
    }

    Workqueue workqueue; // null before bsdthread_register
    long dispatchQueueOffset; // in the data of a thread

    PthreadRegistrationData registration; // null for libsystem_pthread of iOS 7

    /**
     * @return where a thread has its data, from its pthread_t on
     */
    private int getTsdOffset(Emulator<?> emulator) {
        return registration == null ? Pthread.getTsdOffset(emulator) : registration.getTsdOffset(emulator);
    }

    final WorkqueueThread createWorkqueueThread(Emulator<?> emulator, WorkqueueThread.WorkSource source, UnidbgPointer start) {
        int threadId = incrementThreadId(emulator);
        int port = getThreadPort(threadId);
        return new WorkqueueThread(emulator, threadId, source, threadPorts.get(threadId), port, start, pthreadSize, getTsdOffset(emulator), getKernelVersion(emulator));
    }

    protected int bsdthread_terminate(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        final UnidbgPointer freeaddr = context.getPointerArg(0);
        final int freesize = context.getIntArg(1);
        int kport = context.getIntArg(2);
        int joinsem = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("bsdthread_terminate freeaddr={}, freesize={}, kport={}, joinsem={}", freeaddr, freesize, kport, joinsem);
        }
        ports.deallocate(kport);
        if (joinsem != 0) {
            signalSemaphore(joinsem);
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task instanceof ThreadTask) {
            ThreadTask threadTask = (ThreadTask) task;
            threadPorts.remove(threadTask.getId()).destroy();
            cancellation.remove(threadTask.getId());
            threadTask.setExitStatus(0);
            if (freeaddr != null) { // else the guest made the stack, which it keeps
                emulator.getMemory().munmap(freeaddr.peer, freesize);
            }
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        return 0;
    }

    private static final int PTHREAD_START_CUSTOM = 0x1000000;
    private static final int PTHREAD_START_TSD_BASE_SET = 0x10000000; // what a thread is told since iOS 13
    private static final int PTHREAD_START_SUSPENDED = 0x20000000;

    /**
     * @param stack  its size, or its highest address when the guest made it
     * @param thread the struct pthread when the guest made that, for a stack of its own
     */
    protected long bsdthread_create(Emulator<?> emulator, UnidbgPointer start_routine, UnidbgPointer arg, UnidbgPointer stack, UnidbgPointer thread, int flags) {
        if (thread_start == null || pthreadSize <= 0) {
            throw new IllegalStateException();
        }
        if ((flags & PTHREAD_START_SUSPENDED) != 0) {
            throw new UnsupportedOperationException("bsdthread_create start_routine=" + start_routine + ", flags=0x" + Integer.toHexString(flags));
        }
        int threadId = incrementThreadId(emulator);
        long stackSize = stack.peer;
        if ((flags & PTHREAD_START_CUSTOM) == 0) {
            int size = (int) stackSize + emulator.getPageSize(); // with a page that keeps it apart from what is below
            MemoryBlock memoryBlock = emulator.getMemory().malloc(size + pthreadSize, true);
            thread = memoryBlock.getPointer().share(size, 0);
            stack = thread;
        }

        String msg = "bsdthread_create start_routine=" + start_routine + ", arg=" + arg + ", stack=" + stack + ", thread=" + thread + ", flags=0x" + Integer.toHexString(flags);
        log.debug("{}", msg);
        if (verbose) {
            System.out.printf("bsdthread_create start_routine=%s, stack=%s, thread=%s%n", start_routine, stack, thread);
        }
        if (log.isTraceEnabled()) {
            createBreaker(emulator).debug("bsdthread_create start_routine=" + start_routine);
        }

        int port = getThreadPort(threadId);
        UnidbgPointer tsd = thread.share(getTsdOffset(emulator), 0);
        if (registration != null) { // else the new thread stores its port itself once it is set up: pthread_join waits for that
            registration.setThreadPort(tsd, port);
        }
        emulator.getThreadDispatcher().addThread(new BsdThread(emulator, threadId, port, thread_start, thread, start_routine, arg, stack, stackSize, getKernelVersion(emulator) >= 13 ? flags | PTHREAD_START_TSD_BASE_SET : flags, tsd));
        return thread.peer;
    }

    protected int swtch_pri(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pri = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("swtch_pri pri={}, LR={}", pri, context.getLRPointer());
        }
        throw new ThreadContextSwitchException().setReturnValue(0);
    }

    private static final int SWITCH_OPTION_NONE = 0;
    private static final int SWITCH_OPTION_DEPRESS = 1;
    private static final int SWITCH_OPTION_WAIT = 2;
    private static final int SWITCH_OPTION_DISPATCH_CONTENTION = 3;
    private static final int SWITCH_OPTION_OSLOCK_DEPRESS = 4;
    private static final int SWITCH_OPTION_OSLOCK_WAIT = 5;

    /**
     * What a thread calls that cannot have a lock, like that of OSSpinLockLock, for the one that has it to run.
     */
    protected final int thread_switch(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int thread_name = context.getIntArg(0);
        int option = context.getIntArg(1);
        long option_time = context.getIntArg(2) & 0xffffffffL;
        if (log.isDebugEnabled()) {
            log.debug("thread_switch thread_name={}, option={}, option_time={}, LR={}", thread_name, option, option_time, context.getLRPointer());
        }
        switch (option) {
            case SWITCH_OPTION_NONE:
            case SWITCH_OPTION_DEPRESS:
            case SWITCH_OPTION_OSLOCK_DEPRESS:
                throw new ThreadContextSwitchException().setReturnValue(0);
            case SWITCH_OPTION_WAIT:
            case SWITCH_OPTION_OSLOCK_WAIT:
                return sleepThread(emulator, option_time);
            case SWITCH_OPTION_DISPATCH_CONTENTION: // the time is in microseconds
                return sleepThread(emulator, (option_time + 999) / 1000);
            default:
                return Mach.KERN_INVALID_ARGUMENT;
        }
    }

    /**
     * @return 0, also when a signal ends it
     */
    private int sleepThread(Emulator<?> emulator, long millis) {
        return sleepThread(emulator, millis, interrupted -> 0);
    }

    /**
     * @param millis negative to sleep without a limit
     * @param onEnd  gets whether a signal ended it, and gives what the call returns
     */
    final int sleepThread(Emulator<?> emulator, long millis, ToIntFunction<Boolean> onEnd) {
        return waitFor(emulator, new PollWaiter(() -> false, () -> onEnd.applyAsInt(false), millis, () -> onEnd.applyAsInt(true)));
    }

    protected String getKernelOsType() {
        return "Darwin";
    }

    /**
     * @see MachOLoader#setSystemVersion(String)
     */
    protected String getKernelOsRelease() {
        return release.kernel;
    }

    protected String getKernelVersion() {
        return String.format("%s Kernel Version %s: %s", getKernelOsType(), getKernelOsRelease(), release.kernelBuild);
    }

    protected String getBuildVersion() {
        return release.build; // as in SystemVersion.plist
    }

    protected String getKernelHostName() {
        return "unidbg.local";
    }

}
