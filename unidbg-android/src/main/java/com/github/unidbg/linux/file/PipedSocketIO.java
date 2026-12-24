package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileIO;
import com.sun.jna.Pointer;

import java.io.BufferedInputStream;
import java.io.IOException;

public class PipedSocketIO extends TcpSocket implements FileIO {

    private final PipeBuffer incoming = new PipeBuffer();

    public PipedSocketIO(Emulator<?> emulator) {
        super(emulator);
        this.inputStream = new BufferedInputStream(incoming); // which can peek
    }

    public void connectPeer(PipedSocketIO io) {
        this.outputStream = io.incoming.getWriter();
        io.outputStream = this.incoming.getWriter();
    }

    @Override
    protected boolean hasInput() throws IOException {
        return incoming.canRead() || inputStream.available() > 0;
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        flags &= ~MSG_NOSIGNAL;
        final int MSG_EOR = 0x80;
        if (flags == MSG_EOR && dest_addr == null && addrlen == 0) {
            return write(data);
        }

        return super.sendto(data, flags, dest_addr, addrlen);
    }

}
