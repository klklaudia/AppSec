package appsec.safe.login;

import lombok.Getter;
import org.springframework.http.HttpStatus;

/** Login / session error with the HTTP status and the message shown to the user. */
@Getter
public class AuthException extends RuntimeException {

    private final HttpStatus status;

    public AuthException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }
}
