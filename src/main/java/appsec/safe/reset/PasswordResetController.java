package appsec.safe.reset;

import appsec.safe.common.ApiResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class PasswordResetController {

    private final PasswordResetService passwordResetService;

    public record ForgotPasswordRequest(@NotBlank @Email @Size(max = 254) String email) {}

    public record ResetPasswordRequest(@NotBlank @Size(max = 100) String token,
                                       @NotBlank @Size(max = 64) String password) {}

    @PostMapping("/forgot-password")
    public ApiResponse forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        passwordResetService.sendResetLink(request.email());
        return new ApiResponse("If an account with this e-mail exists, we have sent a link to reset the password.",
                List.of());
    }

    @PostMapping("/reset-password")
    public ResponseEntity<ApiResponse> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        List<String> errors = passwordResetService.resetPassword(request.token(), request.password());
        if (!errors.isEmpty()) {
            return ResponseEntity.badRequest().body(new ApiResponse("Password was not changed.", errors));
        }
        return ResponseEntity.ok(new ApiResponse("Your password has been changed. You can log in now.", List.of()));
    }
}
