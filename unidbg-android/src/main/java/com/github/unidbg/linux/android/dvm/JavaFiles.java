package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.GuestFile;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.jni.JavaClasses;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * java.io.File and what opens a file, for the files of the guest. The value of such an object is a {@link File} with the path,
 * which nothing on the host belongs to.
 */
final class JavaFiles {

    private static final int OWNER_ONLY = 0100, EVERYBODY = 0111; // times what is allowed

    private JavaFiles() {
    }

    static DvmObject<?> newFile(BaseVM vm, String path) {
        return vm.resolveClass("java/io/File").newObject(new File(path));
    }

    /**
     * @return the path with the slashes of the guest
     */
    private static String toPath(File file) {
        return file.getPath().replace(File.separatorChar, '/');
    }

    /**
     * An app is in the root directory.
     */
    private static String getAbsolutePath(File file) {
        String path = toPath(file);
        return path.startsWith("/") ? path : "/" + path;
    }

    static GuestFile getGuestFile(BaseVM vm, File file) {
        return new GuestFile(vm.getEmulator(), getAbsolutePath(file));
    }

    private static File getFile(VarArg args, int index) {
        return (File) args.getObjectArg(index).getValue();
    }

    private static Object throwException(BaseVM vm, IOException e) {
        return AndroidClasses.throwException(vm, e.getClass().getName().replace('.', '/'), e.getMessage());
    }

    /**
     * @return the path without links in it and without what does not matter
     */
    private static String getCanonicalPath(BaseVM vm, File file) {
        String path = getAbsolutePath(file);
        String target = vm.getEmulator().getFileSystem().followLinks(path);
        return target == null ? vm.getEmulator().getFileSystem().normalize(path) : target;
    }

    /**
     * @param member the name and the types of a method of java.io.File
     */
    static Object call(BaseVM vm, DvmObject<?> object, String signature, String member, VarArg args) {
        File file = (File) object.getValue();
        String path = toPath(file);
        GuestFile guestFile = getGuestFile(vm, file);
        switch (member) {
            case "getPath()Ljava/lang/String;":
            case "toString()Ljava/lang/String;":
                return new StringObject(vm, path);
            case "getAbsolutePath()Ljava/lang/String;":
                return new StringObject(vm, getAbsolutePath(file));
            case "getAbsoluteFile()Ljava/io/File;":
                return newFile(vm, getAbsolutePath(file));
            case "getCanonicalPath()Ljava/lang/String;":
                return new StringObject(vm, getCanonicalPath(vm, file));
            case "getCanonicalFile()Ljava/io/File;":
                return newFile(vm, getCanonicalPath(vm, file));
            case "getName()Ljava/lang/String;":
                return new StringObject(vm, file.getName());
            case "getParent()Ljava/lang/String;":
                return file.getParentFile() == null ? null : new StringObject(vm, toPath(file.getParentFile()));
            case "getParentFile()Ljava/io/File;":
                return file.getParentFile() == null ? null : newFile(vm, toPath(file.getParentFile()));
            case "isAbsolute()Z":
                return path.startsWith("/");
            case "isHidden()Z":
                return file.getName().startsWith(".");
            case "hashCode()I":
                return path.hashCode() ^ 1234321;
            case "equals(Ljava/lang/Object;)Z": {
                DvmObject<?> other = args.getObjectArg(0);
                return other != null && other.getValue() instanceof File && path.equals(toPath((File) other.getValue()));
            }
            case "compareTo(Ljava/io/File;)I":
                return path.compareTo(toPath(getFile(args, 0)));
            case "exists()Z":
                return guestFile.exists();
            case "isDirectory()Z":
                return guestFile.isDirectory();
            case "isFile()Z":
                return guestFile.isFile();
            case "canRead()Z":
                return guestFile.canAccess(GuestFile.R_OK);
            case "canWrite()Z":
                return guestFile.canAccess(GuestFile.W_OK);
            case "canExecute()Z":
                return guestFile.canAccess(GuestFile.X_OK);
            case "length()J":
                return guestFile.length();
            case "lastModified()J":
                return guestFile.lastModified();
            case "setLastModified(J)Z":
                return guestFile.setLastModified(args.getLongArg(0));
            case "list()[Ljava/lang/String;": {
                List<String> names = guestFile.list();
                return names == null ? null : ArrayObject.newStringArray(vm, names.toArray(new String[0]));
            }
            case "listFiles()[Ljava/io/File;": {
                List<String> names = guestFile.list();
                return names == null ? null : ArrayObject.newObjectArray(vm.resolveClass("java/io/File"),
                        names.stream().map(name -> newFile(vm, toPath(new File(file, name)))).toArray(DvmObject[]::new));
            }
            case "mkdir()Z":
                return mkdir(vm, file);
            case "mkdirs()Z":
                return mkdirs(vm, file);
            case "delete()Z":
                return guestFile.delete() == 0;
            case "renameTo(Ljava/io/File;)Z":
                return guestFile.rename(getAbsolutePath(getFile(args, 0))) == 0;
            case "createNewFile()Z":
                try {
                    return guestFile.create();
                } catch (IOException e) {
                    throwException(vm, e);
                    return false;
                }
            case "setReadOnly()Z":
                return guestFile.setPermission(GuestFile.W_OK * EVERYBODY, false);
            case "setReadable(Z)Z":
                return guestFile.setPermission(GuestFile.R_OK * OWNER_ONLY, args.getIntArg(0) != 0);
            case "setWritable(Z)Z":
                return guestFile.setPermission(GuestFile.W_OK * OWNER_ONLY, args.getIntArg(0) != 0);
            case "setExecutable(Z)Z":
                return guestFile.setPermission(GuestFile.X_OK * OWNER_ONLY, args.getIntArg(0) != 0);
            case "setReadable(ZZ)Z":
                return guestFile.setPermission(GuestFile.R_OK * getPersons(args), args.getIntArg(0) != 0);
            case "setWritable(ZZ)Z":
                return guestFile.setPermission(GuestFile.W_OK * getPersons(args), args.getIntArg(0) != 0);
            case "setExecutable(ZZ)Z":
                return guestFile.setPermission(GuestFile.X_OK * getPersons(args), args.getIntArg(0) != 0);
            default:
                throw new UnsupportedOperationException(signature);
        }
    }

    private static int getPersons(VarArg args) {
        return args.getIntArg(1) != 0 ? OWNER_ONLY : EVERYBODY;
    }

    /**
     * That of the file system makes the directories above as well, which only mkdirs does here.
     */
    private static boolean mkdir(BaseVM vm, File file) {
        File parent = file.getParentFile();
        return (parent == null || getGuestFile(vm, parent).isDirectory()) && getGuestFile(vm, file).mkdir(0700) == 0;
    }

    private static boolean mkdirs(BaseVM vm, File file) {
        if (!getGuestFile(vm, file).exists() && file.getParentFile() != null) {
            mkdirs(vm, file.getParentFile());
        }
        return mkdir(vm, file);
    }

    static DvmObject<?> createTempFile(BaseVM vm, String prefix, String suffix, File directory) {
        if (prefix.length() < 3) {
            boolean old = ((AndroidSyscallHandler) vm.getEmulator().getSyscallHandler()).getSdk() < 24;
            AndroidClasses.throwException(vm, "java/lang/IllegalArgumentException", old ? "prefix must be at least 3 characters" : "Prefix string too short");
            return null;
        }
        try {
            while (true) {
                String name = prefix + ThreadLocalRandom.current().nextInt(Integer.MAX_VALUE) + (suffix == null ? ".tmp" : suffix);
                File file = new File(directory, name);
                if (getGuestFile(vm, file).create()) {
                    return newFile(vm, toPath(file));
                }
            }
        } catch (IOException e) {
            throwException(vm, e);
            return null;
        }
    }

    /**
     * @param type FileInputStream, FileOutputStream, FileReader or FileWriter: what native code sees, which has a file of the
     *             guest and none of the host
     * @return null when the file does not open, for which an exception is pending then
     */
    static DvmObject<?> open(BaseVM vm, Class<?> type, File file, boolean append) {
        GuestFile guestFile = getGuestFile(vm, file);
        try {
            if (type == FileInputStream.class) {
                return JavaClasses.newObject(vm, guestFile.openInput(), type);
            } else if (type == FileOutputStream.class) {
                return JavaClasses.newObject(vm, guestFile.openOutput(append), type);
            } else if (type == FileReader.class) {
                return JavaClasses.newObject(vm, new InputStreamReader(guestFile.openInput(), StandardCharsets.UTF_8), type);
            } else {
                return JavaClasses.newObject(vm, new OutputStreamWriter(guestFile.openOutput(append), StandardCharsets.UTF_8), type);
            }
        } catch (IOException e) {
            throwException(vm, e);
            return null;
        }
    }

    private static final int MODE_APPEND = 0x8000, MODE_WORLD_READABLE = 1, MODE_WORLD_WRITEABLE = 2;

    /**
     * Context.openFileOutput, which lets the group of the app have the file too.
     */
    static DvmObject<?> openOutput(BaseVM vm, File file, int mode) {
        DvmObject<?> stream = open(vm, FileOutputStream.class, file, (mode & MODE_APPEND) != 0);
        if (stream != null) {
            getGuestFile(vm, file).setPermission(0660 | ((mode & MODE_WORLD_READABLE) != 0 ? 4 : 0) | ((mode & MODE_WORLD_WRITEABLE) != 0 ? 2 : 0), true);
        }
        return stream;
    }

}
