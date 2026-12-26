package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * thread_policy with POLICY_TIMESHARE, whose base is one number
 */
public class ThreadPolicyRequest extends UnidbgStructure {

    private static final int POLICY_TIMESHARE = 1;

    public ThreadPolicyRequest(Pointer p) {
        super(p);
    }

    public NDR_record NDR;
    public int policy;
    public int baseCnt;
    public int base_priority;
    public int set_limit;

    /**
     * @return whether the base priority becomes the limit as well, as CFNetwork asks for its thread
     */
    public boolean isFixingPriority() {
        return policy == POLICY_TIMESHARE && baseCnt == 1 && set_limit != 0;
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("NDR", "policy", "baseCnt", "base_priority", "set_limit");
    }

}
