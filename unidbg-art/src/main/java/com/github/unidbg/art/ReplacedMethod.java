package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.Arm64RegisterContext;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.codec.binary.Hex;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/**
 * A method of the guest that runs code of the host: it becomes a native one, whose function is a supervisor call. The runtime has an
 * ArtMethod for each method, see runtime/art_method.h and libdexfile/dex/modifiers.h of ART in Android 16.
 */
final class ReplacedMethod extends Arm64Svc {

    // Where ArtMethod has what
    private static final int DECLARING_CLASS = 0, ACCESS_FLAGS = 4, DATA = 16, ENTRY_POINT = 24, SIZE = 32;

    private static final int JAVA_FLAGS = 0xffff, CONSTRUCTOR = 0x10000, DECLARED_SYNCHRONIZED = 0x20000;
    private static final int NATIVE = 0x100, ABSTRACT = 0x400;
    private static final int DEFAULT = 0x400000, COPIED = 0x1000000, HIDDEN_API = 0x30000000;
    private static final int COMPILE_DO_NOT_BOTHER = 0x2000000;
    private static final int INTRINSIC = 0x80000000; // its number is in the bits that mean something else otherwise

    private static final int REGISTERS = 8; // that arguments are in, of each kind

    private final ArtRuntime runtime;
    private final ArtClass type;
    private final Signature signature;
    private final boolean isStatic;
    private final ArtClass resultType;
    private final Function<ArtCall, Object> code;
    private final UnidbgPointer method;
    private final UnidbgPointer original;

    /**
     * @param method     its ArtMethod
     * @param resultType null for a primitive one
     */
    ReplacedMethod(ArtRuntime runtime, AndroidEmulator emulator, ArtClass type, Signature signature, boolean isStatic, UnidbgPointer method, ArtClass resultType, Function<ArtCall, Object> code) {
        super(type.getName() + "->" + signature);
        this.runtime = runtime;
        this.type = type;
        this.signature = signature;
        this.isStatic = isStatic;
        this.resultType = resultType;
        this.code = code;
        this.method = method;

        int flags = method.getInt(ACCESS_FLAGS);
        if ((flags & ABSTRACT) != 0) {
            throw new IllegalArgumentException(getName() + " has no code, replace the method of a class that implements it");
        }
        this.original = emulator.getMemory().malloc(SIZE, true).getPointer(); // for good: stack traces and calls that run have it
        this.original.write(0, method.getByteArray(0, SIZE), 0, SIZE);

        int kept = JAVA_FLAGS | CONSTRUCTOR | DECLARED_SYNCHRONIZED | ((flags & INTRINSIC) == 0 ? DEFAULT | COPIED | HIDDEN_API : 0);
        method.setInt(ACCESS_FLAGS, flags & kept | NATIVE | COMPILE_DO_NOT_BOTHER);
        method.setPointer(DATA, emulator.getSvcMemory().registerSvc(this));
        method.setLong(ENTRY_POINT, getNativeStub(emulator));
    }

    /**
     * @param method the ArtMethod of one without a result
     */
    static void skipFirstCall(AndroidEmulator emulator, UnidbgPointer method) {
        UnidbgPointer code = method.getPointer(ENTRY_POINT);
        method.setPointer(ENTRY_POINT, emulator.getSvcMemory().registerSvc(new Arm64Svc("skipFirstCall") {
            @Override
            public long handle(Emulator<?> emulator) {
                method.setPointer(ENTRY_POINT, code);
                return 0;
            }
        }));
    }

    private static final String OAT_VERSION = "oat\n259\0";
    private static final int GENERIC_JNI_TRAMPOLINE = 48; // where the header has it, which begins with the version

    /**
     * @return what a call of a native method runs that has no compiled code of its own: it calls the function as JNI wants. The header
     * of the compiled code of the system tells where it is, see OatHeader in runtime/oat/oat.h
     */
    private static long getNativeStub(AndroidEmulator emulator) {
        Module compiled = emulator.getMemory().findModule("boot.oat");
        UnidbgPointer header = Objects.requireNonNull(UnidbgPointer.pointer(emulator, compiled.findSymbolByName("oatdata", false).getAddress()));
        byte[] version = header.getByteArray(0, OAT_VERSION.length());
        if (!OAT_VERSION.equals(new String(version, StandardCharsets.UTF_8))) {
            throw new IllegalStateException("The compiled code of the system has another version than Android 16: " + Hex.encodeHexString(version));
        }
        return header.peer + header.getInt(GENERIC_JNI_TRAMPOLINE);
    }

    private Object callOriginal(ArtObject target, Object[] args) {
        original.setInt(DECLARING_CLASS, method.getInt(DECLARING_CLASS)); // the garbage collector moves the class
        return runtime.callOriginal(target, type, isStatic, original.peer, signature, args);
    }

    @Override
    public long handle(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        List<String> parameters = signature.getParameters();
        long[] values = readArgs(emulator.getBackend(), context, parameters);
        long target = context.getXLong(1);
        long result = runtime.runInThread(context.getPointerArg(0), () -> run(target, parameters, values));
        if (Primitives.isFloatingPoint(signature.getResultType())) {
            byte[] vector = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putLong(result).array();
            emulator.getBackend().reg_write_vector(Arm64Const.UC_ARM64_REG_Q0, vector);
        }
        return result;
    }

    /**
     * They are in registers and on the stack, after the environment and the target.
     */
    private static long[] readArgs(Backend backend, Arm64RegisterContext context, List<String> parameters) {
        long[] values = new long[parameters.size()];
        int general = 2, vector = 0, stack = 0;
        for (int i = 0; i < values.length; i++) {
            boolean floatingPoint = Primitives.isFloatingPoint(parameters.get(i).charAt(0));
            if ((floatingPoint ? vector : general) == REGISTERS) {
                values[i] = context.getStackPointer().getLong(stack++ * 8L);
            } else if (floatingPoint) {
                values[i] = ByteBuffer.wrap(backend.reg_read_vector(Arm64Const.UC_ARM64_REG_Q0 + vector++)).order(ByteOrder.LITTLE_ENDIAN).getLong();
            } else {
                values[i] = context.getXLong(general++);
            }
        }
        return values;
    }

    private long run(long target, List<String> parameters, long[] values) {
        Object[] args = runtime.toHost(parameters, values);
        Object[] arrays = args.clone(); // the code can put other values into the arguments
        ArtObject object = runtime.toHostTarget(target, isStatic);
        Object result = code.apply(new ArtCall(type, signature.toString(), object, args, originalArgs -> callOriginal(object, originalArgs)));
        runtime.writeArrays(arrays, values);
        return runtime.toGuestResult(signature.result, resultType, result);
    }

}
