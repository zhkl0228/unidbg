package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.linux.android.LogCatHandler;
import com.github.unidbg.linux.android.LogCatLevel;
import com.github.unidbg.utils.Inspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The part of logd that native code writes the log to since Android 5.0. Each entry is one message: the number of the log, the
 * thread and the time. In the logs for text the priority, the tag and the text follow.
 */
final class LogDaemon implements LocalSocket.Service {

    private static final Logger log = LoggerFactory.getLogger(LogDaemon.class);

    private static final int LOG_ID_MAIN = 0;
    private static final int LOG_ID_RADIO = 1;
    private static final int LOG_ID_SYSTEM = 3;
    private static final int LOG_ID_CRASH = 4;

    private static final int HEADER_SIZE = 11;

    private final Emulator<?> emulator;

    LogDaemon(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    /**
     * @return null for a log that has something other than text, like that for the events
     */
    private static String getName(int id) {
        switch (id) {
            case LOG_ID_MAIN:
                return "main";
            case LOG_ID_RADIO:
                return "radio";
            case LOG_ID_SYSTEM:
                return "system";
            case LOG_ID_CRASH:
                return "crash";
            default:
                return null;
        }
    }

    /**
     * @return the end of the text, which has no zero behind it when it is too long for an entry
     */
    private static int findEnd(byte[] entry, int start) {
        int end = start;
        while (end < entry.length && entry[end] != 0) {
            end++;
        }
        return end;
    }

    @Override
    public byte[] handle(byte[] entry) {
        String name = getName(entry[0]);
        if (name == null) {
            if (log.isDebugEnabled()) {
                log.debug(Inspector.inspectString(entry, "An entry of the log " + entry[0]));
            }
            return null;
        }
        LogCatLevel level = LogCatLevel.valueOf(entry[HEADER_SIZE]);
        int tagStart = HEADER_SIZE + 1, tagEnd = findEnd(entry, tagStart);
        int textStart = Math.min(tagEnd + 1, entry.length), textEnd = findEnd(entry, textStart);
        String tag = new String(entry, tagStart, tagEnd - tagStart);
        String text = new String(entry, textStart, textEnd - textStart);
        LogCatHandler handler = ((LinuxFileSystem) emulator.getFileSystem()).getLogCatHandler();
        if (handler == null) {
            System.err.printf("[%s]%s/%s: %s%n", name, level, tag, text);
        } else {
            handler.handleLog(name, level, tag, text);
        }
        return null;
    }

}
