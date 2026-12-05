package appsec.safe.activation;

import appsec.safe.activation.token.TokenUtil;
import appsec.safe.activation.token.exception.ExpiredActivationTokenException;
import appsec.safe.activation.token.exception.InvalidActivationTokenException;
import appsec.safe.common.config.AppSecProperties;
import appsec.safe.email.EmailService;
import appsec.safe.entity.ActivationTokenEntity;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.TokenRepository;
import appsec.safe.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Locale;

@Service
@RequiredArgsConstructor
public class ActivationService {

    private final TokenRepository tokenRepository;
    private final UserRepository userRepository;
    private final EmailService emailService;
    private final TokenUtil tokenUtil;

    private final AppSecProperties.Activation activationConf;

    @Transactional
    public void activate(String rawToken) {

        ActivationTokenEntity token = validateToken(TokenUtil.sha256(rawToken));
        UserEntity user = token.getUser();

        user.setActive(true);
        token.setValid(false);

        userRepository.save(user);
        tokenRepository.save(token);
    }

    private ActivationTokenEntity validateToken(String hash) {
        ActivationTokenEntity token = tokenRepository.findByTokenHash(hash)
                .orElseThrow(InvalidActivationTokenException::new);

        if (!token.isValid()) {
            throw new InvalidActivationTokenException();
        }
        if (token.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new ExpiredActivationTokenException();
        }

        return token;
    }

    @Transactional
    public void resendLink(String email) {
        String normalized = email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
        if (normalized.isEmpty() || normalized.length() > 254) {
            return;
        }

        UserEntity user = userRepository.findByEmail(normalized)
                .orElse(null);

        if (user == null || cannotResend(user)) {
            return;
        }

        if (user.isActive()) {
            emailService.sendInfoAccountActive(user.getEmail());
            return;
        }

        tokenRepository.findAllByUserAndValidTrue(user).forEach(t -> t.setValid(false));
        tokenUtil.createToken(user);
    }

    private boolean cannotResend(UserEntity user) {
        LocalDateTime now = LocalDateTime.now();
        return isBeforeCooldown(user, now) || isTokenDailyLimitExceeded(user, now);
    }

    private boolean isBeforeCooldown(UserEntity user, LocalDateTime now) {
        return tokenRepository.findTopByUserOrderByCreatedAtDesc(user)
                .map(last -> last.getCreatedAt().isAfter(now.minusMinutes(activationConf.getResendCooldownMinutes())))
                .orElse(false);
    }

    private boolean isTokenDailyLimitExceeded(UserEntity user, LocalDateTime now) {
        return tokenRepository.countByUserAndCreatedAtAfter(user, now.minusDays(1))
                >= activationConf.getMaxTokensPerUserPerDay();
    }
}
