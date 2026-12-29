package android.os;

public class Binder implements IBinder {
    @Override
    public IInterface queryLocalInterface(String descriptor) {
        throw new AssertionError("Only to compile against");
    }
}
