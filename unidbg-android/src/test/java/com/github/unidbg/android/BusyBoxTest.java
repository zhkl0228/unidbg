package com.github.unidbg.android;

import com.github.unidbg.linux.android.AndroidApp;

public class BusyBoxTest {

    public static void main(String[] args) {
        try (AndroidApp app = AndroidApp.open("unidbg-android/src/test/resources/example_binaries/busybox")) {
            // not https, for which it forks
            int code = app.run("wget", "http://ip-api.com/json/?lang=zh-CN", "-O", "-");
            System.out.println("exit code: " + code);
        }
    }

}
