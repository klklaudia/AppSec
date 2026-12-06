package appsec.safe.session;

import appsec.safe.activation.token.TokenUtil;
import appsec.safe.entity.SessionEntity;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.SessionRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;

/** Creates, validates and destroys server-side sessions. */
@Service
public class SessionService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int TOKEN_BYTES = 32;          // 256 bits
    private static final int MAX_TOKEN_LENGTH = 100;    // anything longer cannot be one of our tokens

    private final SessionRepository sessionRepository;
    private final long idleTimeoutMinutes;
    private final long absoluteTimeoutMinutes;

    public SessionService(SessionRepository sessionRepository,
                          @Value("${appsec.session.idle-timeout-minutes:15}") long idleTimeoutMinutes,
                          @Value("${appsec.session.absolute-timeout-minutes:480}") long absoluteTimeoutMinutes) {
        this.sessionRepository = sessionRepository;
        this.idleTimeoutMinutes = idleTimeoutMinutes;
        this.absoluteTimeoutMinutes = absoluteTimeoutMinutes;
    }

    /** Value of a valid session: who is logged in. */
    public record SessionUser(Integer userId, String username, String email) {}

    /** Starts a new session and returns the raw token (only the browser ever sees it). */
    @Transactional
    public String create(UserEntity user, String ip, String userAgent) {
        String rawToken = newToken();
        LocalDateTime now = LocalDateTime.now();
        sessionRepository.save(SessionEntity.builder()
                .sessionTokenHash(TokenUtil.sha256(rawToken))
                .user(user)
                .createdAt(now)
                .lastActivityAt(now)
                .expiresAt(now.plusMinutes(absoluteTimeoutMinutes))
                .ip(truncate(ip, 50))
                .userAgent(truncate(userAgent, 255))
                .build());
        return rawToken;
    }

    /**
     * Returns the logged-in user if the token belongs to a live session and extends the idle timeout.
     * Expired sessions are revoked on the way, so they can never come back.
     */
    @Transactional
    public Optional<SessionUser> validate(String rawToken) {
        Optional<SessionEntity> found = find(rawToken);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        SessionEntity session = found.get();
        LocalDateTime now = LocalDateTime.now();
        if (session.isRevoked()) {
            return Optional.empty();
        }
        if (isExpired(session, now)) {
            session.setRevoked(true);
            return Optional.empty();
        }
        session.setLastActivityAt(now);
        UserEntity user = session.getUser();
        return Optional.of(new SessionUser(user.getUserId(), user.getUsername(), user.getEmail()));
    }

    /** Destroys the session (logout). Unknown or already revoked tokens are ignored. */
    @Transactional
    public void revoke(String rawToken) {
        find(rawToken).ifPresent(session -> session.setRevoked(true));
    }

    private Optional<SessionEntity> find(String rawToken) {
        if (rawToken == null || rawToken.isBlank() || rawToken.length() > MAX_TOKEN_LENGTH) {
            return Optional.empty();
        }
        return sessionRepository.findWithUserByTokenHash(TokenUtil.sha256(rawToken));
    }

    private boolean isExpired(SessionEntity session, LocalDateTime now) {
        return !now.isBefore(session.getExpiresAt())
                || !now.isBefore(session.getLastActivityAt().plusMinutes(idleTimeoutMinutes));
    }

    private static String newToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
