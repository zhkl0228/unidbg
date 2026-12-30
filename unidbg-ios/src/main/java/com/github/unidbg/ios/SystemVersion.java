package com.github.unidbg.ios;

/**
 * A version of iOS or macOS, such as 16.6, which is 16.6.0.
 */
class SystemVersion {

    final int major;
    final int minor;
    final int patch;

    SystemVersion(String version) {
        String[] numbers = (version + ".0.0").split("\\.");
        this.major = Integer.parseInt(numbers[0]);
        this.minor = Integer.parseInt(numbers[1]);
        this.patch = Integer.parseInt(numbers[2]);
    }

    /**
     * @param packed as Mach-O files have it
     */
    SystemVersion(int packed) {
        this.major = packed >>> 16;
        this.minor = packed >> 8 & 0xff;
        this.patch = packed & 0xff;
    }

    /**
     * As Mach-O files have it: xxxx.yy.zz.
     */
    int packed() {
        return major << 16 | minor << 8 | patch;
    }

    /**
     * @return the version of iOS that came with this one of macOS: 14 with 11, the first for this CPU, and the same one since 26
     */
    SystemVersion ofMacToIos() {
        return major >= 26 ? this : new SystemVersion(major + 3 + "." + minor + "." + patch);
    }

    @Override
    public String toString() {
        return major + "." + minor + "." + patch;
    }

}
