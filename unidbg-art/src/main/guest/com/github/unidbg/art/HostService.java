package com.github.unidbg.art;

import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;

import java.util.HashMap;
import java.util.Map;

/** A service of the system: whatever interface its caller wants, code of the host answers. */
final class HostService extends Binder {

    /** What android.os.ServiceManager knows already, which is any service. */
    static final class All extends HashMap<String, IBinder> {
        @Override
        public synchronized IBinder get(Object name) {
            return computeIfAbsent((String) name, _ -> new HostService());
        }
    }

    private final Map<String, IInterface> interfaces = new HashMap<>();

    @Override
    public IInterface queryLocalInterface(String descriptor) {
        synchronized (interfaces) {
            return interfaces.computeIfAbsent(descriptor, name -> {
                try {
                    return (IInterface) HostObject.create(0, Class.forName(name), this);
                } catch (ClassNotFoundException e) {
                    throw new IllegalArgumentException(e);
                }
            });
        }
    }

}
