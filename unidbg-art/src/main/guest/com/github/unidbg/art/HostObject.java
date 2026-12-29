package com.github.unidbg.art;

import java.lang.invoke.MethodType;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

/** Implements an interface with code of the host. */
final class HostObject implements InvocationHandler {

    private final int id;
    private final HostService service; // null for an object of the app

    private HostObject(int id, HostService service) {
        this.id = id;
        this.service = service;
    }

    static Object create(int id, Class<?> type, HostService service) {
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, new HostObject(id, service));
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) {
        String name = method.getName();
        if (method.getDeclaringClass() == Object.class) {
            switch (name) {
                case "equals":
                    return proxy == args[0];
                case "hashCode":
                    return System.identityHashCode(proxy);
                default:
                    return proxy.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(proxy));
            }
        }
        if (service != null && name.equals("asBinder")) {
            return service;
        }
        String types = MethodType.methodType(method.getReturnType(), method.getParameterTypes()).toMethodDescriptorString();
        return call(id, proxy, method.getDeclaringClass(), name + types, args == null ? new Object[0] : args);
    }

    private static native Object call(int id, Object proxy, Class<?> type, String method, Object[] args);

}
