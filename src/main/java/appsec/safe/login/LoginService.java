package appsec.safe.login;

import appsec.safe.entity.UserEntity;
import appsec.safe.repository.UserRepository;
import appsec.safe.security.PasswordManager;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class LoginService {

    private final UserRepository userRepository;
    private final PasswordManager passwordManager;

    public void login(LoginRequest request) {
        String username = request.username();
        UserEntity user = userRepository.findByUsername(username)
                .orElse(null);
        if (user == null) {
            // reponse: failed credentials
            throw new RuntimeException("Login failed.");
        }
        if (user.isBlocked()) {
            throw new RuntimeException("Blocked account.");
        }
        if (!passwordManager.verify(request.password(), user.getHashedPassword())) {
            int userLoginAttempts = user.getLoginAttempts() + 1;
            user.setLoginAttempts(userLoginAttempts);
            if(userLoginAttempts > 5) {
                user.setBlocked(true);
            }
            userRepository.save(user);
            throw new RuntimeException("Login failed.");
        }
        user.setLoginAttempts(0);
        user.setLastActivity(LocalDateTime.now());
        userRepository.save(user);
    }

}
