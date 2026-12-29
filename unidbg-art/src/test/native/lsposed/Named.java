package com.example.lsposed;

/** For Entry.invoke. */
class Named {

    final String name;

    Named(String name) {
        this.name = name;
    }

    String describe(int number) {
        return "named " + name + number;
    }

    static class Renamed extends Named {

        Renamed() {
            super("never");
        }

        @Override
        String describe(int number) {
            return "renamed " + name + number;
        }

    }

}
