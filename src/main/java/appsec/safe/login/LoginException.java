package appsec.safe.login;

import lombok.AllArgsConstructor;

public class LoginException extends RuntimeException {
//    private final HttpStatus status;
//    private final List<String> errors;

    public LoginException() {
        super("Login failed.");
    }
}
