package com.github.unidbg.debugger;

public enum  DebuggerType {

    /**
     * console debugger
     */
    CONSOLE,

    /**
     * gdb server
     */
    GDB_SERVER,

    /**
     * lldb server
     */
    LLDB_SERVER,

    /**
     * The remote ARM Linux/Android debugger server of IDA Pro 9.5
     */
    ANDROID_SERVER_V9_5,

    /**
     * The remote ARM Linux/Android debugger server of IDA Pro 9.1 to 9.4
     */
    ANDROID_SERVER_V9_1

}
