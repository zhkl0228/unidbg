package com.example.lsposed;

/** Of the library in META-INF/xposed/native_init.list, which hooks functions of the app and of the system. */
final class Hooks {

    private Hooks() {
    }

    static native String run(String command);

}
