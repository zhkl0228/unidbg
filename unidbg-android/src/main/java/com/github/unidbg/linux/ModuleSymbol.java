package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import net.fornwall.jelf.ElfSymbol;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.Collection;
import java.util.List;

public class ModuleSymbol {

    private static final Logger log = LoggerFactory.getLogger(ModuleSymbol.class);

    final String soName;
    final ElfSymbol symbol;
    final Pointer relocationAddr;
    final String toSoName;

    /**
     * The address of the symbol, without the addend.
     */
    private final long address;

    /**
     * The addend, which counts for a hook too: a guest may keep the address of a function plus a key.
     */
    final long offset;

    /**
     * It stays when a program is loaded that has the symbol too: the address is that of a hook, or 0 for a weak symbol that
     * no library has.
     */
    private final boolean fixed;

    /**
     * A symbol for {@link #resolve(Collection, boolean, List, SvcMemory)}
     */
    ModuleSymbol(String soName, ElfSymbol symbol, Pointer relocationAddr, long offset) {
        this(soName, symbol, relocationAddr, null, 0, offset, false);
    }

    ModuleSymbol(String soName, ElfSymbol symbol, Pointer relocationAddr, String toSoName, long address, long offset, boolean fixed) {
        this.soName = soName;
        this.symbol = symbol;
        this.relocationAddr = relocationAddr;
        this.toSoName = toSoName;
        this.address = address;
        this.offset = offset;
        this.fixed = fixed;
    }

    private ModuleSymbol resolve(ElfSymbol symbol, String toSoName, long address, boolean fixed) {
        return new ModuleSymbol(soName, symbol, relocationAddr, toSoName, address, offset, fixed);
    }

    /**
     * @param module the library that has the symbol
     */
    ModuleSymbol resolve(LinuxModule module, ElfSymbol elfSymbol, List<HookListener> listeners, SvcMemory svcMemory) throws IOException {
        long address = module.getAddress(elfSymbol);
        for (HookListener listener : listeners) {
            long hook = listener.hook(svcMemory, module.name, elfSymbol.getName(), address);
            if (hook > 0) {
                module.hookMap.put(elfSymbol.getName(), hook);
                return resolve(elfSymbol, module.name, hook, true);
            }
        }
        return resolve(elfSymbol, module.name, address, false);
    }

    /**
     * @return what the relocation of a weak symbol gets that no library has
     */
    ModuleSymbol resolveMissing() {
        return resolve(symbol, "0", 0, true);
    }

    /**
     * @param anyVersion whether a symbol of another version does too
     */
    private ModuleSymbol find(Collection<Module> modules, boolean anyVersion, List<HookListener> listeners, SvcMemory svcMemory) throws IOException {
        final String symbolName = symbol.getName();
        for (Module m : modules) {
            LinuxModule module = (LinuxModule) m;
            Long symbolHook = module.hookMap.get(symbolName);
            if (symbolHook != null) {
                return resolve(symbol, module.name, symbolHook, true);
            }

            ElfSymbol elfSymbol = anyVersion ? module.getELFSymbolByName(symbolName) : module.getELFSymbolByName(symbolName, symbol.getVersion());
            if (elfSymbol != null && !elfSymbol.isUndef()) {
                switch (elfSymbol.getBinding()) {
                    case ElfSymbol.BINDING_GLOBAL:
                    case ElfSymbol.BINDING_WEAK:
                        return resolve(module, elfSymbol, listeners, svcMemory);
                }
            }
        }
        return null;
    }

    final ModuleSymbol resolve(Collection<Module> modules, boolean resolveWeak, List<HookListener> listeners, SvcMemory svcMemory) throws IOException {
        final String symbolName = symbol.getName();
        ModuleSymbol found = find(modules, false, listeners, svcMemory);
        if (found == null) {
            // The linker gives up here. A library that is newer than those of the system may still run
            found = find(modules, true, listeners, svcMemory);
            if (found != null) {
                log.warn("[{}]{} of the version {} is in no library, takes that of {}, which has the version {}", soName, symbolName, symbol.getVersion(), found.toSoName, found.symbol.getVersion());
            }
        }
        if (found != null) {
            return found;
        }

        if (resolveWeak && symbol.getBinding() == ElfSymbol.BINDING_WEAK) {
            return resolveMissing();
        }

        if ("dlopen".equals(symbolName) ||
                "dlclose".equals(symbolName) ||
                "dlsym".equals(symbolName) ||
                "dlerror".equals(symbolName) ||
                "dladdr".equals(symbolName) ||
                "android_update_LD_LIBRARY_PATH".equals(symbolName) ||
                "android_get_LD_LIBRARY_PATH".equals(symbolName) ||
                "dl_iterate_phdr".equals(symbolName) ||
                "android_dlopen_ext".equals(symbolName) ||
                "android_set_application_target_sdk_version".equals(symbolName) ||
                "android_get_application_target_sdk_version".equals(symbolName) ||
                "android_init_namespaces".equals(symbolName) ||
                "android_create_namespace".equals(symbolName) ||
                "dlvsym".equals(symbolName) ||
                "android_dlwarning".equals(symbolName) ||
                "dl_unwind_find_exidx".equals(symbolName) ||
                "__tls_get_addr".equals(symbolName) ||
                "__aeabi_read_tp".equals(symbolName)) {
            if (resolveWeak) {
                for (HookListener listener : listeners) {
                    long hook = listener.hook(svcMemory, "libdl.so", symbolName, 0);
                    if (hook > 0) {
                        return resolve(symbol, "libdl.so", hook, true);
                    }
                }
            }
        }

        return null;
    }

    /**
     * @param module the program that has the symbol too
     */
    long relocation(Emulator<?> emulator, LinuxModule module, ElfSymbol symbol) {
        final long value = (fixed ? address : module.getAddress(symbol)) + offset;
        relocationAddr.setPointer(0, UnidbgPointer.pointer(emulator, value));
        return value;
    }

    void relocation(Emulator<?> emulator, LinuxModule owner) throws IOException {
        final long value = address + offset;
        relocationAddr.setPointer(0, UnidbgPointer.pointer(emulator, value));
        if (symbol != null) {
            owner.resolvedSymbols.add(this);
            owner.registerImportedSymbol(UnidbgPointer.nativeValue(relocationAddr),
                    toSoName == null ? soName : toSoName, symbol.getName(), value);
        }
    }

    public ElfSymbol getSymbol() {
        return symbol;
    }

    String getSymbolName() {
        try {
            return symbol.getName();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    Pointer getRelocationAddr() {
        return relocationAddr;
    }

}
