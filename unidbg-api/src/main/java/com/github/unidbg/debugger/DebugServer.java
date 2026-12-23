package com.github.unidbg.debugger;

public interface DebugServer extends Debugger, Runnable {

    int PACKET_SIZE = 1024;

    String DEBUG_EXEC_NAME = "unidbg";

}
