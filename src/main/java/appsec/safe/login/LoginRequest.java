package appsec.safe.login;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Login form. The username pattern is the same as at registration, so a username
 * that could never exist is rejected before any database lookup (and cannot inject into logs).
 */
public record LoginRequest(
        @NotBlank
        @Pattern(regexp = "^[A-Za-z0-9]{3,20}$", message = "must be 3-20 letters or digits")
        String username,

        @NotBlank
        @Size(max = 64)
        String password,

        @NotBlank(message = "Please confirm that you are not a robot.")
        @Size(max = 4000)
        String captchaResponse
) {
    @Override
    public String toString() {
        return "LoginRequest[username=" + username + ", password=***]";
    }
}
