package appsec.safe.login;

import appsec.safe.entity.UserEntity;
import appsec.safe.repository.UserRepository;
import appsec.safe.security.PasswordManager;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;

@Slf4j
@Service
public class LoginService {

    /** One message for every failure, so the response does not reveal whether the account exists or is active. */
    public static final String INVALID_CREDENTIALS = "Invalid username or password.";

    private final UserRepository userRepository;
    private final PasswordManager passwordManager;

    /**
     * Hash of a random password. For unknown usernames the password is checked against it,
     * so the response takes as long as for an existing user (no user enumeration by timing).
     */
    private final String dummyHash;

    public LoginService(UserRepository userRepository, PasswordManager passwordManager) {
        this.userRepository = userRepository;
        this.passwordManager = passwordManager;
        byte[] random = new byte[16];
        new SecureRandom().nextBytes(random);
        this.dummyHash = passwordManager.hash(Base64.getEncoder().encodeToString(random));
    }

    @Transactional
    public UserEntity authenticate(String username, String password, String clientIp) {
        Optional<UserEntity> found = userRepository.findByUsername(username);
        // The Argon2id check always runs, also when the user does not exist.
        boolean passwordMatches = passwordManager.verify(
                password, found.map(UserEntity::getHashedPassword).orElse(dummyHash));

        if (found.isEmpty() || !passwordMatches || !found.get().isActive()) {
            // username is restricted to [A-Za-z0-9] by LoginRequest, so it is safe to log
            log.warn("Failed login for username '{}' from {}", username, clientIp);
            throw new AuthException(HttpStatus.UNAUTHORIZED, INVALID_CREDENTIALS);
        }

        UserEntity user = found.get();
        user.setLastActivity(LocalDateTime.now());
        log.info("User '{}' logged in from {}", username, clientIp);
        return user;
    }
}
