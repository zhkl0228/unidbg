package com.github.unidbg.spi;

import com.github.unidbg.Module;

/**
 * Is told about the init functions of a module, also about those that run because native code calls dlopen.
 */
public interface InitFunctionListener {

    /**
     * @param initFunction the address in memory
     * @param index        counts those of the module that are called, from 0
     */
    void onPreCallInitFunction(Module module, long initFunction, int index);

    void onPostCallInitFunction(Module module, long initFunction, int index);

}
