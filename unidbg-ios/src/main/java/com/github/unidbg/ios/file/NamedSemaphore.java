package com.github.unidbg.ios.file;

/**
 * A semaphore of sem_open, which is there until it has no name and nobody has it open any more.
 */
public final class NamedSemaphore {

    private final String name;
    private int value; // how often it can be taken without a wait

    public NamedSemaphore(String name, int value) {
        this.name = name;
        this.value = value;
    }

    public void post() {
        value++;
    }

    public boolean canTake() {
        return value > 0;
    }

    public void take() {
        value--;
    }

    @Override
    public String toString() {
        return "NamedSemaphore{name='" + name + "', value=" + value + '}';
    }

}
