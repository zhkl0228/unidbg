package com.github.unidbg.art;

import java.util.ArrayList;
import java.util.List;

/**
 * A method with its types, such as <code>sign([BLjava/lang/String;)[B</code>
 */
final class Signature {

    private final String method;
    final String name;
    final String types;
    private final List<String> parameters = new ArrayList<>();
    final String result;

    Signature(String method) {
        int begin = method.indexOf('('), end = method.indexOf(')');
        if (begin == -1 || end == -1) {
            throw new IllegalArgumentException("The signature is missing, as in " + method + "(Ljava/lang/String;)[B");
        }
        this.method = method;
        this.name = method.substring(0, begin);
        this.types = method.substring(begin);
        this.result = method.substring(end + 1);
        for (int i = begin + 1; i < end; ) {
            int start = i;
            while (method.charAt(i) == '[') {
                i++;
            }
            i = method.charAt(i) == 'L' ? method.indexOf(';', i) + 1 : i + 1;
            parameters.add(method.substring(start, i));
        }
    }

    /**
     * @return the first letter of the type, which tells what of it a function of JNI is for
     */
    char getResultType() {
        return result.charAt(0);
    }

    List<String> getParameters() {
        return parameters;
    }

    /**
     * @return the types of the parameters, of which there have to be as many as arguments
     */
    List<String> getParameters(Object[] args) {
        if (args.length != parameters.size()) {
            throw new IllegalArgumentException(method + " has " + parameters.size() + " arguments, and " + args.length + " are given");
        }
        return parameters;
    }

    @Override
    public String toString() {
        return method;
    }

}
