package com.github.unidbg.linux.android.dvm;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * A jobject or a jclass. On a device the ones JNI functions return are no pointers but indirect references: Dalvik since
 * Android 4.0 and ART encode an entry of a table as {@code serial << 20 | index << 2 | kind}, with the kinds below.
 * <p>
 * An object has one entry number for all its references, which then differ in their kind only.
 * <p>
 * The arguments of a native method are no indirect references in ART, but the addresses of references on the stack, see
 * {@link ArtMembers#pushHandleScope}: {@link BaseVM} knows the object of each.
 */
final class IndirectRef {

    static final int HANDLE_SCOPE = 0;
    static final int LOCAL = VM.JNILocalRefType;
    static final int GLOBAL = VM.JNIGlobalRefType;
    static final int WEAK_GLOBAL = VM.JNIWeakGlobalRefType;

    private static final int KIND_MASK = 0x3;
    private static final int INDEX_BITS = 16;
    private static final int MAX_SERIAL = 0xfff;

    private static final AtomicInteger next = new AtomicInteger();

    private IndirectRef() {}

    /**
     * @return a new entry number, in place in a reference without a kind. They repeat after some 268 million.
     */
    static int newEntry() {
        int number = next.getAndIncrement();
        int serial = (number >>> INDEX_BITS) % MAX_SERIAL + 1;
        return serial << 20 | (number & ((1 << INDEX_BITS) - 1)) << 2;
    }

    static int getEntry(int ref) {
        return ref & ~KIND_MASK;
    }

    static int getKind(int ref) {
        return ref & KIND_MASK;
    }

}
