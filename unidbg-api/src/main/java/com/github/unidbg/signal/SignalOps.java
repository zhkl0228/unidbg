package com.github.unidbg.signal;

public interface SignalOps {

    SigSet getSigMaskSet();
    void setSigMaskSet(SigSet sigMaskSet);

    SigSet getSigPendingSet();
    void setSigPendingSet(SigSet sigPendingSet);

    /**
     * @return null without one
     */
    AlternateStack getAlternateStack();
    void setAlternateStack(AlternateStack alternateStack);

}
