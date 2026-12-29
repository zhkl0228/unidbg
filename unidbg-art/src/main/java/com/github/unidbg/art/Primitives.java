package com.github.unidbg.art;

import com.github.unidbg.CallResult;

import java.lang.reflect.Array;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The primitive types of Java, by the letters that signatures have for them.
 */
final class Primitives {

    private static final String TYPES = "ZBCSIJFD";
    private static final Class<?>[] CLASSES = {boolean.class, byte.class, char.class, short.class, int.class, long.class, float.class, double.class};
    private static final Class<?>[] BOXES = {Boolean.class, Byte.class, Character.class, Short.class, Integer.class, Long.class, Float.class, Double.class};
    private static final int[] SIZES = {1, 1, 2, 2, 4, 8, 4, 8};

    private Primitives() {
    }

    static boolean isPrimitive(String type) {
        return type.length() == 1;
    }

    /**
     * @param box such as Integer
     */
    static char getType(Class<?> box) {
        for (int i = 0; i < BOXES.length; i++) {
            if (BOXES[i] == box) {
                return TYPES.charAt(i);
            }
        }
        throw new IllegalArgumentException("The guest has no value for an object of " + box);
    }

    /**
     * @return null when it is not the name of a box
     */
    static Class<?> getBox(String className) {
        for (Class<?> box : BOXES) {
            if (box.getName().equals(className)) {
                return box;
            }
        }
        return null;
    }

    /**
     * @return the type of the elements, 0 when it is not an array of a primitive type
     */
    static char getArrayType(Object array) {
        String name = array.getClass().getName();
        return name.length() == 2 && name.charAt(0) == '[' ? name.charAt(1) : 0;
    }

    static Object newArray(char type, int length) {
        return Array.newInstance(CLASSES[TYPES.indexOf(type)], length);
    }

    /**
     * @return the elements as the guest has them in its memory
     */
    static byte[] getElements(Object array) {
        char type = getArrayType(array);
        int length = Array.getLength(array);
        ByteBuffer buffer = ByteBuffer.allocate(length * SIZES[TYPES.indexOf(type)]).order(ByteOrder.LITTLE_ENDIAN);
        switch (type) {
            case 'Z':
                for (boolean value : (boolean[]) array) {
                    buffer.put((byte) (value ? 1 : 0));
                }
                break;
            case 'B':
                buffer.put((byte[]) array);
                break;
            case 'C':
                buffer.asCharBuffer().put((char[]) array);
                break;
            case 'S':
                buffer.asShortBuffer().put((short[]) array);
                break;
            case 'I':
                buffer.asIntBuffer().put((int[]) array);
                break;
            case 'J':
                buffer.asLongBuffer().put((long[]) array);
                break;
            case 'F':
                buffer.asFloatBuffer().put((float[]) array);
                break;
            case 'D':
                buffer.asDoubleBuffer().put((double[]) array);
                break;
        }
        return buffer.array();
    }

    static void setElements(Object array, byte[] elements) {
        ByteBuffer buffer = ByteBuffer.wrap(elements).order(ByteOrder.LITTLE_ENDIAN);
        switch (getArrayType(array)) {
            case 'Z':
                for (int i = 0; i < elements.length; i++) {
                    ((boolean[]) array)[i] = elements[i] != 0;
                }
                break;
            case 'B':
                buffer.get((byte[]) array);
                break;
            case 'C':
                buffer.asCharBuffer().get((char[]) array);
                break;
            case 'S':
                buffer.asShortBuffer().get((short[]) array);
                break;
            case 'I':
                buffer.asIntBuffer().get((int[]) array);
                break;
            case 'J':
                buffer.asLongBuffer().get((long[]) array);
                break;
            case 'F':
                buffer.asFloatBuffer().get((float[]) array);
                break;
            case 'D':
                buffer.asDoubleBuffer().get((double[]) array);
                break;
        }
    }

    /**
     * @return the value as the argument of a function has to be, which goes to another register for a float or a double
     */
    static Object toType(char type, Object value) {
        switch (type) {
            case 'J':
                return ((Number) value).longValue();
            case 'F':
                return ((Number) value).floatValue();
            case 'D':
                return ((Number) value).doubleValue();
            default:
                return value;
        }
    }

    /**
     * @return what a jvalue of JNI has for it
     */
    static long toBits(char type, Object value) {
        switch (type) {
            case 'Z':
                return (Boolean) value ? 1 : 0;
            case 'C':
                return (Character) value;
            case 'F':
                return Float.floatToRawIntBits(((Number) value).floatValue());
            case 'D':
                return Double.doubleToRawLongBits(((Number) value).doubleValue());
            default:
                return ((Number) value).longValue();
        }
    }

    static boolean isFloatingPoint(char type) {
        return type == 'F' || type == 'D';
    }

    /**
     * @param type V for a method without a result
     */
    static Object toHost(char type, CallResult result) {
        switch (type) {
            case 'F':
                return result.floatValue();
            case 'D':
                return result.doubleValue();
            default:
                return fromBits(type, result.longValue());
        }
    }

    /**
     * @param type V for no value
     * @param bits of a register, whose upper ones can be anything for a smaller type
     */
    static Object fromBits(char type, long bits) {
        switch (type) {
            case 'V':
                return null;
            case 'Z':
                return (bits & 0xff) != 0;
            case 'B':
                return (byte) bits;
            case 'C':
                return (char) bits;
            case 'S':
                return (short) bits;
            case 'I':
                return (int) bits;
            case 'J':
                return bits;
            case 'F':
                return Float.intBitsToFloat((int) bits);
            case 'D':
                return Double.longBitsToDouble(bits);
            default:
                throw new IllegalArgumentException("Unknown type of a value: " + type);
        }
    }

}
