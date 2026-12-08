package appsec.safe.common;

import appsec.safe.activation.token.exception.ExpiredActivationTokenException;
import appsec.safe.activation.token.exception.InvalidActivationTokenException;
import appsec.safe.login.BlockedAccountException;
import appsec.safe.login.LoginException;
import appsec.safe.registration.RegistrationException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.List;

@Slf4j
@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiResponse> handleValidation(MethodArgumentNotValidException ex) {
        List<String> errors = ex.getBindingResult().getFieldErrors().stream()
                .map(error -> error.getField() + ": " + error.getDefaultMessage())
                .sorted()
                .toList();
        return body(HttpStatus.BAD_REQUEST, "Validation failed.", errors);
    }

    @ExceptionHandler(RegistrationException.class)
    public ResponseEntity<ApiResponse> handleRegistration(RegistrationException ex) {
        return body(ex.getStatus(), "Registration failed.", ex.getErrors());
    }

    @ExceptionHandler({HttpMessageNotReadableException.class, HttpMediaTypeNotSupportedException.class})
    public ResponseEntity<ApiResponse> handleBadRequest(Exception ex) {
        return body(HttpStatus.BAD_REQUEST, "Malformed request.", List.of());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiResponse> handleUnexpected(Exception ex) {
        log.error("Unexpected error", ex);
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "Unexpected server error.", List.of());
    }

    @ExceptionHandler(InvalidActivationTokenException.class)
    public ResponseEntity<ApiResponse> handleInvalidActivationToken(
            InvalidActivationTokenException ex) {

        return body(
                HttpStatus.BAD_REQUEST,
                "Invalid activation link.",
                List.of()
        );
    }

    @ExceptionHandler(ExpiredActivationTokenException.class)
    public ResponseEntity<ApiResponse> handleExpiredActivationToken(
            ExpiredActivationTokenException ex) {

        return body(
                HttpStatus.BAD_REQUEST,
                "Expired activation link.",
                List.of()
        );
    }

    @ExceptionHandler(LoginException.class)
    public ResponseEntity<ApiResponse> handleLogin(LoginException ex) {
        return body(
                HttpStatus.UNAUTHORIZED,
                "Wrong credentials or your account is inactive.",
                List.of()
        );
    }

    @ExceptionHandler(BlockedAccountException.class)
    public ResponseEntity<ApiResponse> handleBlockedAccount(BlockedAccountException ex) {
        return body(
                HttpStatus.BAD_REQUEST,
                "Your account is blocked. To unblock it, restart your password.",
                List.of()
        );
    }

    private static ResponseEntity<ApiResponse> body(HttpStatus status, String message, List<String> errors) {
        return ResponseEntity.status(status).body(new ApiResponse(message, errors));
    }
}
