package com.github.unidbg.ios.mach;

/**
 * The screen of an iPhone 5s.
 */
final class Screen {

    static final int WIDTH = 640, HEIGHT = 1136; // in pixels
    static final int DOTS_PER_INCH = 326;
    static final int SCALE = 2;
    static final double FRAME_DURATION = 1 / 60d; // in seconds

    private Screen() {
    }

    static float toMillimeters(int pixels) {
        return pixels * 25.4f / DOTS_PER_INCH;
    }

}
