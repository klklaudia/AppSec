package appsec.safe.activation.token;

import appsec.safe.email.EmailService;
import appsec.safe.entity.ActivationTokenEntity;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.TokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;

@Component
@RequiredArgsConstructor
public final class TokenUtil {

    @Value("${appsec.activation.token-ttl-minutes}")
    private int tokenTtlMinutes;

    // pseudo-random number generator
    private static final SecureRandom RANDOM = new SecureRandom();

    private final TokenRepository tokenRepository;
    private final EmailService emailService;

    public void createToken(UserEntity user) {
        String rawToken = newToken();
        LocalDateTime now = LocalDateTime.now();
        tokenRepository.save(ActivationTokenEntity.builder()
                .tokenHash(TokenUtil.sha256(rawToken))
                .user(user)
                .email(user.getEmail())
                .createdAt(now)
                .expiresAt(now.plusMinutes(tokenTtlMinutes))
                .build());
        emailService.sendActivationEmail(user.getEmail(), rawToken);
    }

    public static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String newToken() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

}