package appsec.safe.reset;

import appsec.safe.activation.token.TokenUtil;
import appsec.safe.email.EmailService;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.UserRepository;
import appsec.safe.security.PasswordManager;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;

@Service
@RequiredArgsConstructor
public class PasswordResetService {

    private static final int TOKEN_TTL_MINUTES = 15;

    private final UserRepository userRepository;
    private final PasswordManager passwordManager;
    private final EmailService emailService;

    public void sendResetLink(String email) {
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        userRepository.findByEmail(normalized).filter(UserEntity::isActive).ifPresent(user -> {
            if (user.getResetTokenExpiresAt() != null && user.getResetTokenExpiresAt().isAfter(LocalDateTime.now())) {
                return;
            }
            String rawToken = TokenUtil.newToken();                       // 128-bit random token
            user.setResetTokenHash(TokenUtil.sha256(rawToken));
            user.setResetTokenExpiresAt(LocalDateTime.now().plusMinutes(TOKEN_TTL_MINUTES));
            userRepository.save(user);
            emailService.sendPasswordResetEmail(user.getEmail(), rawToken, TOKEN_TTL_MINUTES);
        });
    }

    public List<String> resetPassword(String rawToken, String newPassword) {
        UserEntity user = userRepository.findByResetTokenHash(TokenUtil.sha256(rawToken)).orElse(null);
        if (user == null || user.getResetTokenExpiresAt().isBefore(LocalDateTime.now())) {
            return List.of("Invalid or expired link.");
        }

        PasswordManager.ValidationResult check = passwordManager.validate(newPassword, user.getUsername(), user.getEmail());
        if (!check.valid()) {
            return check.errors();
        }

        user.setHashedPassword(passwordManager.hash(newPassword));
        user.setResetTokenHash(null);
        user.setResetTokenExpiresAt(null);
        user.setLoginAttempts(0);
        user.setBlocked(false);
        userRepository.save(user);
        return List.of();
    }
}
