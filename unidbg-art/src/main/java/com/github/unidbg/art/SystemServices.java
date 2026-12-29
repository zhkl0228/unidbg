package com.github.unidbg.art;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Answers for the services of the system, which are other processes on a device.
 */
final class SystemServices {

    private static final Logger log = LoggerFactory.getLogger(SystemServices.class);

    private final Map<String, Function<ArtCall, Object>> answers = new HashMap<>();

    /**
     * @param interfaceName with slashes or dots
     */
    void answer(String interfaceName, String method, Function<ArtCall, Object> code) {
        answers.put(getKey(interfaceName, method), code);
    }

    /**
     * Unless there is an answer already.
     */
    void answerByDefault(String interfaceName, String method, Function<ArtCall, Object> code) {
        answers.putIfAbsent(getKey(interfaceName, method), code);
    }

    private static String getKey(String interfaceName, String method) {
        return interfaceName.replace('/', '.') + "->" + method;
    }

    private final Map<String, String> settings = new HashMap<>();

    void setSetting(String table, String name, String value) {
        settings.put(table + "/" + name, value);
    }

    /**
     * @return null for one that is not set
     */
    String getSetting(String table, String name) {
        String value = settings.get(table + "/" + name);
        log.debug("The setting {} of the table {} is {}", name, table, value);
        return value;
    }

    Object call(ArtCall call) {
        String method = call.getDeclaringClass().getName() + "->" + call.getMethod();
        Function<ArtCall, Object> code = answers.get(method);
        if (code == null) {
            log.warn("Nobody answers for the system, see ArtApp.answer: {} with {}", method, Arrays.deepToString(call.getArgs()));
            throw new UnsupportedOperationException(method);
        }
        return code.apply(call);
    }

}
