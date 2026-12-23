package com.github.unidbg.ios.objc.processor;

import com.github.unidbg.Symbol;
import com.github.unidbg.ios.ExportSymbol;
import com.github.unidbg.ios.FileImage;
import com.github.unidbg.ios.MachO;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.ios.objc.ObjectiveCProcessor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

/**
 * The methods of the classes and categories an image defines, read from its file: the names of the methods of an image
 * whose symbol table names none of them.
 */
public class CDObjectiveC2Processor implements ObjectiveCProcessor {

    private static final Logger log = LoggerFactory.getLogger(CDObjectiveC2Processor.class);

    /** The name of each method by the address of its implementation in the file: the first name, when methods share one. */
    private final NavigableMap<Long, String> methods = new TreeMap<>();

    public CDObjectiveC2Processor(MachOModule module) {
        FileImage image = new FileImage(module);
        for (long entry : listEntries(module, "__objc_classlist")) {
            try {
                long address = image.readRebase(entry);
                Objc2Class objc2Class = Objc2Class.read(image, address);
                addMethods('-', objc2Class.name, objc2Class.methods);
                addMethods('+', objc2Class.name, Objc2Class.readMetaclass(image, address).methods);
            } catch (RuntimeException e) {
                log.warn("Skipped the ObjC class listed at 0x{} in {}", Long.toHexString(entry), module.name, e);
            }
        }
        for (long entry : listEntries(module, "__objc_catlist")) {
            try {
                Objc2Category category = Objc2Category.read(image, image.readRebase(entry));
                addMethods('-', category.name, category.instanceMethods);
                addMethods('+', category.name, category.classMethods);
            } catch (RuntimeException e) {
                log.warn("Skipped the ObjC category listed at 0x{} in {}", Long.toHexString(entry), module.name, e);
            }
        }
    }

    /** The addresses of the pointers in the list section, none when the image has no such section. */
    private static long[] listEntries(MachOModule module, String sectionName) {
        io.kaitai.MachO.SegmentCommand64.Section64 section = module.objcSections.get(sectionName);
        long[] entries = new long[section == null ? 0 : (int) (section.size() / 8)];
        for (int i = 0; i < entries.length; i++) {
            entries[i] = section.addr() + 8L * i;
        }
        return entries;
    }

    private void addMethods(char kind, String className, List<Objc2Method> list) {
        for (Objc2Method method : list) {
            if (!methods.containsKey(method.imp)) {
                methods.put(method.imp, kind + "[" + className + ' ' + method.name + ']');
            }
        }
    }

    @Override
    public Symbol findObjcSymbol(Symbol bestSymbol, long targetAddress, MachOModule module) {
        Map.Entry<Long, String> method = methods.floorEntry(targetAddress);
        if (method == null || (bestSymbol != null && bestSymbol.getAddress() >= module.base + method.getKey())) {
            return bestSymbol;
        }
        return new ExportSymbol(method.getValue(), module.base + method.getKey(), module, 0, MachO.EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE);
    }

}
