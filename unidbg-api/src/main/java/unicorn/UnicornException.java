package unicorn;

/**
 * Thrown by the unicorn binding; the unicorn native library looks it up by this name.
 */
public class UnicornException extends RuntimeException {

    public UnicornException() {
        super();
    }

    public UnicornException(String msg) {
        super(msg);
    }

}
