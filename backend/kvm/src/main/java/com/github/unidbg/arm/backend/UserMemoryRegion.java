package com.github.unidbg.arm.backend;

/**
 * The memory of a slot of KVM.
 */
final class UserMemoryRegion {

    final int slot;
    final long address;
    final long size;
    final long hostAddress;
    final boolean pool; // whether it is for new pages, of which any can be mapped, or for just those that the host has

    UserMemoryRegion(int slot, long address, long size, long hostAddress, boolean pool) {
        this.slot = slot;
        this.address = address;
        this.size = size;
        this.hostAddress = hostAddress;
        this.pool = pool;
    }

    long end() {
        return address + size;
    }

    long toHost(long address) {
        return hostAddress + address - this.address;
    }

}
