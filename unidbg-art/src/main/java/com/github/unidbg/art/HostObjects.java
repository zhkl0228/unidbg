package com.github.unidbg.art;

import org.apache.commons.io.IOUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/**
 * Objects of the guest whose methods are code of the host. Their classes are in src/main/guest.
 */
final class HostObjects {

    private static final String CALL = "call(ILjava/lang/Object;Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;";

    private final ArtRuntime runtime;
    private final ArtClass hostObject;
    private final ArtClass hostService;
    private final List<Function<ArtCall, Object>> codes = new ArrayList<>(); // by the number that an object has

    /**
     * @param services answers what the guest asks a service of the system
     */
    HostObjects(ArtRuntime runtime, Function<ArtCall, Object> services) {
        this.runtime = runtime;
        ArtObject dex = runtime.findClass("java/nio/ByteBuffer").callStatic("wrap([B)Ljava/nio/ByteBuffer;", (Object) readClasses());
        ArtObject classLoader = runtime.findClass("dalvik/system/InMemoryDexClassLoader").newObject("(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V", dex, null);
        String name = getClass().getPackage().getName();
        this.hostObject = classLoader.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", name + ".HostObject");
        hostObject.replace(CALL, this::call);

        codes.add(services);
        this.hostService = classLoader.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", name + ".HostService");
        ArtClass all = classLoader.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", name + ".HostService$All");
        runtime.findClass("android/os/ServiceManager").setStaticField("sCache:Ljava/util/Map;", all.newObject("()V"));
    }

    private static byte[] readClasses() {
        try (InputStream dex = HostObjects.class.getResourceAsStream("host.dex")) {
            return IOUtils.toByteArray(Objects.requireNonNull(dex));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param type an interface
     */
    ArtObject create(ArtClass type, Function<ArtCall, Object> code) {
        codes.add(code);
        return hostObject.callStatic("create(ILjava/lang/Class;Lcom/github/unidbg/art/HostService;)Ljava/lang/Object;", codes.size() - 1, type, null);
    }

    /**
     * @param interfaceName by which the guest uses the service, with dots
     */
    ArtObject createService(String interfaceName) {
        return hostService.newObject("()V").call("queryLocalInterface(Ljava/lang/String;)Landroid/os/IInterface;", interfaceName);
    }

    private Object call(ArtCall call) {
        String method = call.getArg(3);
        ArtCall implemented = new ArtCall(call.getArg(2), method, call.getArg(1), call.getArg(4), null);
        Object result = codes.get(call.<Integer>getArg(0)).apply(implemented);
        return runtime.toGuestObject(new Signature(method).result, result);
    }

}
