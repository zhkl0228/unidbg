package com.github.unidbg.frida;

import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.firmware.Progress;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Has <a href="https://frida.re">Frida</a> work in the process of the guest, with a script or with its tools.
 */
public final class Frida<T extends NewFileIO> {

    private static final int SERVE_MILLIS = 100;

    private final Emulator<T> emulator;
    private final FridaGadget platform;

    private Supplier<File> gadget;
    private FridaBridges bridges;
    private int port;

    public Frida(Emulator<T> emulator, FridaGadget platform) {
        this.emulator = emulator;
        this.platform = platform;
        setVersion(FridaVersion.LATEST);
    }

    public void setVersion(FridaVersion version) {
        gadget = () -> platform.getFile(version.getGadget());
        bridges = new FridaBridges(version::getToolsUrl);
    }

    /**
     * @param version such as 17.32.3
     */
    public void setVersion(String version) {
        setGadget(() -> platform.getFile(version));
    }

    /**
     * @param gadget a file that is there already
     */
    public void setGadget(File gadget) {
        setGadget(() -> gadget);
    }

    private void setGadget(Supplier<File> gadget) {
        this.gadget = gadget;
        bridges = new FridaBridges(FridaVersion.LATEST::getToolsUrl);
    }

    /**
     * Runs a script, whose hooks are in place once this returns. What it logs goes to the output of the process, before the call of
     * Java returns during which it did so.
     *
     * @param setup JavaScript that runs before it, on its first line
     */
    public void loadScript(File script, String setup) {
        JSONObject interaction = new JSONObject();
        interaction.put("type", "script");
        interaction.put("path", script.getName());
        Map<String, byte[]> files = new HashMap<>();
        try {
            files.put(script.getName(), FridaBridges.addTo(FileUtils.readFileToByteArray(script), setup));
        } catch (IOException e) {
            throw new UncheckedIOException("Read the script " + script, e);
        }
        emulator.getSyscallHandler().addIOResolver((e, path, oflags) -> open(e, bridges.read(path), oflags, path));
        load(interaction, files);
    }

    private static <T extends NewFileIO> FileResult<T> open(Emulator<T> emulator, byte[] data, int oflags, String path) {
        return data == null ? null : FileResult.success(emulator.getFileSystem().createByteArrayFileIO(data, oflags, path));
    }

    /**
     * Listens for the tools of Frida on this host, and returns once one of them has attached to the process or, when it spawned it, has
     * resumed it with its hooks in place.
     */
    public void listen(int port) {
        this.port = port;
        JSONObject interaction = new JSONObject();
        interaction.put("type", "listen");
        interaction.put("address", "127.0.0.1");
        interaction.put("port", port);
        Progress.print("Frida waits for its tools: frida -H 127.0.0.1:" + port + " -f re.frida.Gadget -l hook.js");
        load(interaction, new HashMap<>());
    }

    /**
     * Runs the threads of the guest until no tool of Frida is connected anymore: only then do they answer it.
     */
    public void serve() {
        UnixSyscallHandler<T> handler = (UnixSyscallHandler<T>) emulator.getSyscallHandler();
        while (handler.getOpenFiles().anyMatch(file -> file.getAcceptedPort() == port)) {
            emulator.getThreadDispatcher().runThreads(SERVE_MILLIS, TimeUnit.MILLISECONDS);
        }
    }

    /**
     * @param files those that the gadget finds next to itself while it is loaded
     */
    private void load(JSONObject interaction, Map<String, byte[]> files) {
        File library = gadget.get();
        JSONObject config = new JSONObject();
        config.put("interaction", interaction);
        files.put(FilenameUtils.getBaseName(library.getName()) + ".config", config.toJSONString().getBytes(StandardCharsets.UTF_8));
        emulator.getSyscallHandler().addIOResolver((e, path, oflags) -> open(e, files.get(FilenameUtils.getName(path)), oflags, path));

        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        List<Task> others = dispatcher.getTaskList();
        emulator.callGuest(() -> emulator.loadLibrary(library));
        files.clear();
        if (emulator.getFailure() != null) {
            throw new IllegalStateException("Frida failed to start: " + library, emulator.getFailure());
        }
        List<Task> threads = dispatcher.getTaskList();
        threads.removeAll(others);
        dispatcher.setBackgroundThreads(threads);
    }

}
