package com.github.unidbg.linux;

import com.github.unidbg.file.linux.AndroidFileIO;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * A program that the guest starts, see {@link ProgramRunner}.
 */
public final class Program {

    private final String path;
    private final List<String> args;
    private final List<String> env;
    private final AndroidFileIO output;
    private final AndroidFileIO error;

    Program(String path, List<String> args, List<String> env, AndroidFileIO output, AndroidFileIO error) {
        this.path = path;
        this.args = Collections.unmodifiableList(args);
        this.env = Collections.unmodifiableList(env);
        this.output = output;
        this.error = error;
    }

    /**
     * @return the file of the program, /system/bin/sh for popen and system
     */
    public String getPath() {
        return path;
    }

    /**
     * @return the arguments, the first is the name of the program
     */
    public List<String> getArgs() {
        return args;
    }

    /**
     * @return the environment, as NAME=value
     */
    public List<String> getEnv() {
        return env;
    }

    /**
     * @return the command given to popen or system, else the arguments with a space between them
     */
    public String getCommand() {
        int command = args.size() == 4 && "--".equals(args.get(2)) ? 3 : 2; // the libc.so of Android 16 has it before the command
        return args.size() == command + 1 && "-c".equals(args.get(1)) ? args.get(command) : String.join(" ", args);
    }

    /**
     * @return what the program writes to its standard output, which popen reads
     */
    public OutputStream getOutput() {
        return new FileOutput(output);
    }

    public OutputStream getError() {
        return new FileOutput(error);
    }

    @Override
    public String toString() {
        return path + " " + args;
    }

    private static final class FileOutput extends OutputStream {
        private final AndroidFileIO file;

        FileOutput(AndroidFileIO file) {
            this.file = file;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[]{(byte) b});
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (file == null) {
                throw new IOException("The guest closed the descriptor before it started the program");
            }
            int written = file.write(Arrays.copyOfRange(b, off, off + len));
            if (written != len) {
                throw new IOException("write " + file + " gave " + written + " for " + len + " bytes");
            }
        }
    }

}
