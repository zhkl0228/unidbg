package com.github.unidbg.frida;

/**
 * The version of Frida: of its gadget, and of the tools whose bridges give a script <code>Java</code>, <code>ObjC</code> and
 * <code>Swift</code>. Those that are named here were tested.
 */
public enum FridaVersion {

    /**
     * Whatever is the newest, which is looked for once a day.
     */
    LATEST(null, null),

    /**
     * The last one of Frida 16, for scripts that use what Frida 17 does not have anymore, such as <code>Module.findExportByName</code>.
     * Its gadget has the bridges itself.
     */
    V16_7_19("16.7.19", null),

    V17_32_3("17.32.3", "https://files.pythonhosted.org/packages/8d/06/bec2d4c51fbe3c2770f2fb68411368815fa0e8bb30173759d189bb6a0c36/frida_tools-14.13.2-py3-none-any.whl");

    private final String gadget;
    private final String toolsUrl;

    FridaVersion(String gadget, String toolsUrl) {
        this.gadget = gadget;
        this.toolsUrl = toolsUrl;
    }

    /**
     * @return such as 17.32.3
     */
    String getGadget() {
        if (this != LATEST) {
            return gadget;
        }
        String release = LatestRelease.GADGET.getUrl();
        return release.substring(release.lastIndexOf('/') + 1);
    }

    /**
     * @return where the archive with the bridges is
     */
    String getToolsUrl() {
        return this == LATEST ? LatestRelease.TOOLS.getUrl() : toolsUrl;
    }

}
