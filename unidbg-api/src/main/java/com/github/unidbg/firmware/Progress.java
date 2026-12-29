package com.github.unidbg.firmware;

import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Shows on the console how far something is that takes minutes, whatever the harness logs: in one line of a terminal, or in a
 * line now and then elsewhere.
 */
public final class Progress {

    private static final long MEGABYTE = 1 << 20;

    private final boolean terminal = System.console() != null;
    private final long intervalNanos = terminal ? TimeUnit.MILLISECONDS.toNanos(200) : TimeUnit.SECONDS.toNanos(5);

    private final String action;
    private final long total;
    private final long startNanos = System.nanoTime();
    private long shownNanos = startNanos;
    private int width;

    /**
     * @param action such as Downloading
     */
    public Progress(String action, long total) {
        this.action = action;
        this.total = total;
    }

    public static void print(String message) {
        System.out.println("[firmware] " + message);
    }

    public static String toMegabytes(long bytes) {
        return bytes / MEGABYTE + " MB";
    }

    public void show(long done) {
        long now = System.nanoTime();
        if (now - shownNanos < intervalNanos) {
            return;
        }
        shownNanos = now;
        double seconds = (now - startNanos) / 1e9;
        String line = String.format(Locale.US, "[firmware] %s %s of %s (%d%%), %.1f MB/s, %s left", action, toMegabytes(done), toMegabytes(total), done * 100 / total,
                done / seconds / MEGABYTE, done == 0 ? "?" : toTime((long) (seconds * (total - done) / done)));
        if (terminal) {
            System.out.print("\r" + String.format("%-" + Math.max(1, width) + "s", line)); // over the last one
            System.out.flush();
            width = line.length();
        } else {
            System.out.println(line);
        }
    }

    public void finish(String message) {
        if (width > 0) {
            System.out.println();
        }
        print(message + " in " + toTime(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - startNanos)));
    }

    private static String toTime(long seconds) {
        return String.format("%d:%02d", seconds / 60, seconds % 60);
    }

}
