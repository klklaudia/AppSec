package appsec.safe.login;

public class LoginException extends RuntimeException {
//    private final HttpStatus status;
//    private final List<String> errors;

    public LoginException() {
        super("Wrong credentials.");
    }
}
