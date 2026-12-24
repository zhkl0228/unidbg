package com.github.unidbg.linux.android.dvm;

import java.util.HashMap;
import java.util.Map;

/**
 * The methods or the fields of a class native code asked for: by signature to give the same id again, by id to find the
 * member of a call.
 */
final class MemberTable<T> {

    private final Map<String, Long> ids = new HashMap<>();
    private final Map<Long, T> members = new HashMap<>();

    Long getId(String signature) {
        return ids.get(signature);
    }

    T get(long id) {
        return members.get(id);
    }

    void put(String signature, long id, T member) {
        ids.put(signature, id);
        members.put(id, member);
    }

}
