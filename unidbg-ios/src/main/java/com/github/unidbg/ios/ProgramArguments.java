package com.github.unidbg.ios;

import com.github.unidbg.arm.ARM;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;

import java.util.ArrayList;
import java.util.List;

/**
 * What a program is started with: the arguments of its main function, which the initializers of every image get as well.
 */
final class ProgramArguments {

    final int argc;
    final UnidbgPointer argv;
    final UnidbgPointer envp;
    final UnidbgPointer apple;

    /**
     * Writes the arrays as the kernel does, one behind the other: the runtime of Go finds the second and the third by the first.
     *
     * @param apple what the kernel tells the program, first of all its path
     */
    ProgramArguments(Memory memory, int pointerSize, List<UnidbgPointer> args, List<UnidbgPointer> envs, List<UnidbgPointer> apple) {
        List<UnidbgPointer> pointers = new ArrayList<>(args);
        pointers.add(null);
        pointers.addAll(envs);
        pointers.add(null);
        pointers.addAll(apple);
        pointers.add(null);
        argc = args.size();
        argv = memory.allocateStack(ARM.alignSize(pointers.size() * pointerSize));
        for (int i = 0; i < pointers.size(); i++) {
            argv.setPointer((long) i * pointerSize, pointers.get(i));
        }
        envp = argv.share((argc + 1L) * pointerSize, 0);
        this.apple = envp.share((envs.size() + 1L) * pointerSize, 0);
    }

}
