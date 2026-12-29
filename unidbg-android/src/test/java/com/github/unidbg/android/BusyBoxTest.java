package com.github.unidbg.android;

import com.github.unidbg.linux.android.AndroidApp;

public class BusyBoxTest {

    public static void main(String[] args) {
        try (AndroidApp app = AndroidApp.open("unidbg-android/src/test/resources/example_binaries/busybox")) {
            // Looks for openssl first, then forks a child that does TLS by itself
            int code = app.run("wget", "https://ipinfo.io/json", "-O", "-");
            System.out.println("exit code: " + code);
        }
    }

}
