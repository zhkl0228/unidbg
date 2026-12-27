package com.github.unidbg.file.ios;

import java.util.Map;

public class DarwinFileAttr {

    public Map<String, byte[]> xattr;
    public int uid;
    public int gid;
    public int mode;
    public int flags;
    public Integer protectionClass; // null when it is the one of any such file

}
