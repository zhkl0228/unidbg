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
    int SIOCGIFNETMASK = 0x891b;	/* get network PA mask		*/
    int SIOCGIFMETRIC = 0x891d;		/* get metric			*/
    int SIOCGIFMTU = 0x8921;		/* get MTU size			*/
    int SIOCGIFHWADDR = 0x8927;		/* Get hardware address		*/
    int SIOCGIFINDEX = 0x8933;		/* name -> if_index mapping	*/
    int SIOCGIFTXQLEN = 0x8942;		/* Get the tx queue length	*/

    int POLLRDHUP = 0x2000;

    int F_DUPFD_CLOEXEC = 1030;
    int F_ADD_SEALS = 1033;
    int F_GET_SEALS = 1034;

    int fstat(Emulator<?> emulator, StatStructure stat);

    int getdents64(Pointer dirp, int size);

    AndroidFileIO accept(Pointer addr, Pointer addrlen);

    int statfs(StatFS statFS);

    /**
     * @return what fchmod, fchown and futimens change, null for what has no name in the file system, like a pipe, and for
     * a device.
     */
    @Override
    default Inode getInode(Emulator<?> emulator) {
        return null;
    }

    /**
     * @return whether it was deleted while it is open
     */
    default boolean isDeleted(Emulator<?> emulator) {
        Inode inode = getInode(emulator);
        return inode != null && inode.getLinks() == 0;
    }

    /**
     * @return where the link in /proc/self/fd leads to
     */
    default String getDescriptorPath(Emulator<AndroidFileIO> emulator) {
        String path = getPath();
        if (path == null || !path.startsWith("/")) {
            return path; // of a pipe or a socket
        }
        return emulator.getFileSystem().getPath(this) + (isDeleted(emulator) ? " (deleted)" : "");
    }

    /**
     * @return what /proc/self/maps calls memory that is mapped from it
     */
    default String getMappedPath(Emulator<AndroidFileIO> emulator) {
        return getDescriptorPath(emulator);
    }

    /**
     * Allocates space, which makes the file longer when it ends before.
     */
    default int fallocate(int mode, long offset, long length) {
        return -UnixEmulator.ENODEV;
    }

    /**
     * @return how many bytes a read has to ask for: with less it fails with EINVAL, and does not wait
     */
    default int getLeastReadSize() {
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
