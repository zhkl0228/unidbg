package com.github.unidbg.file.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.linux.struct.StatFS;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

public interface AndroidFileIO extends NewFileIO {

    int SIOCGIFNAME = 0x8910;		/* get iface name		*/
    int SIOCGIFCONF = 0x8912;		/* get iface list		*/
    int SIOCGIFFLAGS = 0x8913;		/* get flags			*/
    int SIOCGIFADDR = 0x8915;		/* get PA address		*/
    int SIOCGIFBRDADDR = 0x8919;	/* get broadcast PA address	*/
    int SIOCGIFHWADDR = 0x8927;		/* Get hardware address		*/
    int SIOCGIFINDEX = 0x8933;		/* name -> if_index mapping	*/

    int POLLIN = 0x1;
    int POLLOUT = 0x4;
    int POLLERR = 0x8;
    int POLLHUP = 0x10;
    int POLLRDHUP = 0x2000;

    int fstat(Emulator<?> emulator, StatStructure stat);

    int getdents64(Pointer dirp, int size);

    AndroidFileIO accept(Pointer addr, Pointer addrlen);

    int statfs(StatFS statFS);

    /**
     * @return what fchmod, fchown and futimens change, null for what has no name in the file system, like a pipe, and for
     * a device.
     */
    default Inode getInode(Emulator<?> emulator) {
        return null;
    }

    /**
     * Allocates space, which makes the file longer when it ends before.
     */
    default int fallocate(int mode, long offset, long length) {
        return -UnixEmulator.ENODEV;
    }

    /**
     * @return what poll and epoll report of this file now, whatever they were asked for.
     */
    default int getPollEvents() {
        return canRead() ? POLLIN | POLLOUT : POLLOUT;
    }

    /**
     * @return how many bytes a read has to ask for: with less it fails with EINVAL, and does not wait
     */
    default int getLeastReadSize() {
        return 0;
    }

    /**
     * @return how many milliseconds a read may wait, SO_RCVTIMEO of a socket, 0 for no limit.
     */
    default long getReceiveTimeout() {
        return 0;
    }

    /**
     * An epoll with EPOLLET reports a file again when this has grown.
     *
     * @return how much has come in so far, read or not, the end of the input included.
     */
    default long getTotalInput() {
        throw new UnsupportedOperationException("EPOLLET of " + getClass().getName());
    }
}
