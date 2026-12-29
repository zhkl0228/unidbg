package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.Arm64RegisterContext;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.function.Function;

/**
 * A method of the guest that runs code of the host: it becomes a native one, whose function is a supervisor call.
 */
final class ReplacedMethod extends Arm64Svc {

    private static final int REGISTERS = 8; // that arguments are in, of each kind

    private final ArtRuntime runtime;
    private final ArtClass type;
    private final Signature signature;
    private final boolean isStatic;
    private final ArtClass resultType;
    private final Function<ArtCall, Object> code;
    private final ArtMethod original;

    /**
     * @param resultType null for a primitive one
     */
    ReplacedMethod(ArtRuntime runtime, AndroidEmulator emulator, CompiledCode compiledCode, ArtClass type, Signature signature, boolean isStatic, ArtMethod method, ArtClass resultType, Function<ArtCall, Object> code) {
        super(type.getName() + "->" + signature);
        this.runtime = runtime;
        this.type = type;
        this.signature = signature;
        this.isStatic = isStatic;
        this.resultType = resultType;
        this.code = code;
        if (method.isAbstract()) {
            throw new IllegalArgumentException(getName() + " has no code, replace the method of a class that implements it");
        }
        this.original = method.copy();
        method.setFunction(compiledCode, emulator.getSvcMemory().registerSvc(this));
    }

    private Object callOriginal(ArtObject target, Object[] args) {
        return runtime.callOriginal(target, type, isStatic, original.getAddress(), signature, args);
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
