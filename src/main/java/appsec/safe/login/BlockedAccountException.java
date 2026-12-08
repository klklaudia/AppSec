package appsec.safe.login;

public class BlockedAccountException extends RuntimeException {
    public BlockedAccountException() {
        super("Your account is blocked.");
    }
}
