package appsec.safe.login;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @NotBlank(message = "Username is required.")
        String username,
        @NotBlank(message = "Password is required.")
        String password
//        @NotBlank(message = "Please confirm that you are not a robot.")
//        @Size(max = 4000, message = "CAPTCHA response is too long.")
//        String captchaResponse
) {}
