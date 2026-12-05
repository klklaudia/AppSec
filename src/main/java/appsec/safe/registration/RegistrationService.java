package appsec.safe.registration;

import appsec.safe.activation.token.TokenUtil;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.UserRepository;
import appsec.safe.security.PasswordManager;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;

@Service
@RequiredArgsConstructor
public class RegistrationService {

    private final UserRepository userRepository;
    private final PasswordManager passwordManager;
    private final TokenUtil tokenUtil;

    @Transactional
    public void register(RegisterRequest request) {
        String username = request.username().trim();
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        String password = request.password();
        dataValidation(username, email, password);

        UserEntity user = UserEntity.builder()
                .username(username)
                .email(email)
                .hashedPassword(passwordManager.hash(request.password()))
                .active(false)
                .build();

        try {
            UserEntity saved = userRepository.saveAndFlush(user);
            tokenUtil.createToken(saved);
        } catch (DataIntegrityViolationException ex) {
            // Race between the exists-checks above and the insert; UNIQUE constraints decide.
            throw new RegistrationException(HttpStatus.CONFLICT, "Username or e-mail address is already in use.");
        }
    }

    private void dataValidation(String username, String email, String password) {
        PasswordManager.ValidationResult passwordCheck =
                passwordManager.validate(password, username, email);
        if (!passwordCheck.valid()) {
            throw new RegistrationException(HttpStatus.BAD_REQUEST, passwordCheck.errors());
        }

        if (userRepository.existsByUsername(username)) {
            throw new RegistrationException(HttpStatus.CONFLICT, "Username is already taken.");
        }
        if (userRepository.existsByEmail(email)) {
            throw new RegistrationException(HttpStatus.CONFLICT, "E-mail address is already in use.");
        }
    }
}
