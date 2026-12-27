package com.github.unidbg.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.AlternateStack;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalTask;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

abstract class AbstractTask extends BaseTask implements Task {

    protected final int id;

    public AbstractTask(int id) {
        this.id = id;
    }

    private SigSet sigMaskSet;
    private SigSet sigPendingSet;

    @Override
    public SigSet getSigMaskSet() {
        return sigMaskSet;
    }

    @Override
    public SigSet getSigPendingSet() {
        return sigPendingSet;
    }

    @Override
    public void setSigMaskSet(SigSet sigMaskSet) {
        this.sigMaskSet = sigMaskSet;
    }

    @Override
    public void setSigPendingSet(SigSet sigPendingSet) {
        this.sigPendingSet = sigPendingSet;
    }

    private AlternateStack alternateStack;

    @Override
    public AlternateStack getAlternateStack() {
        return alternateStack;
    }

    @Override
    public void setAlternateStack(AlternateStack alternateStack) {
        this.alternateStack = alternateStack;
    }

    @Override
    public int getId() {
        return id;
    }

    private final List<SignalTask> signalTaskList = new ArrayList<>();

    @Override
    public final void addSignalTask(SignalTask task) {
        RunnableTask interrupted = signalTaskList.isEmpty() ? this : signalTaskList.get(signalTaskList.size() - 1);
        signalTaskList.add(task);

        Waiter waiter = interrupted.getWaiter();
        if (waiter != null) {
            waiter.onSignal(task);
        }
    }

    @Override
    public void removeSignalTask(SignalTask task) {
        signalTaskList.remove(task);
    }

    @Override
    public List<SignalTask> getSignalTaskList() {
        return signalTaskList.isEmpty() ? Collections.emptyList() : new ArrayList<>(signalTaskList);
    }

    private int suspensions;

    @Override
    public final void suspend() {
        suspensions++;
    }

    @Override
    public final boolean resume() {
        if (suspensions == 0) {
            return false;
        }
        suspensions--;
        return true;
    }

    @Override
    public final int getSuspensions() {
        return suspensions;
    }

    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        return false;
    }

    @Override
    protected final String getStatus() {
        if (isFinish()) {
            return "Finished";
        } else if (suspensions == 0 && canDispatch()) {
            return "Runnable";
        } else {
            return "Paused";
        }
    }

}
