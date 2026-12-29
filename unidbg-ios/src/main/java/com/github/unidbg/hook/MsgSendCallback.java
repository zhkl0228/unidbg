package com.github.unidbg.hook;

import com.github.unidbg.Emulator;
import com.sun.jna.Pointer;

public interface MsgSendCallback {

    /**
     * @return <code>true</code> to skip the message, which gives 0 then, as one to nil does
     */
    boolean onMsgSend(Emulator<?> emulator, boolean systemClass, String className, String cmd, Pointer lr);

}
