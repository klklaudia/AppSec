package appsec.safe.login;

import appsec.safe.entity.UserEntity;
import appsec.safe.repository.UserRepository;
import appsec.safe.security.PasswordManager;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class LoginService {

    private final UserRepository userRepository;
    private final PasswordManager passwordManager;
    private final SecurityContextRepository securityContextRepository;

    private final int MAX_LOGIN_ATTEMPTS = 10;

    public void login(LoginRequest request,
                      HttpServletRequest httpServletRequest,
                      HttpServletResponse httpServletResponse) {

        loginUser(request);
        saveSession(request, httpServletRequest, httpServletResponse);
    }

    private void loginUser(LoginRequest request) {
        String username = request.username();
        UserEntity user = userRepository.findByUsername(username)
                .orElse(null);
        if (user == null || !user.isActive()) {
            // TODO dummy check
            throw new LoginException();
        }
        if (user.isBlocked()) {
            throw new BlockedAccountException();
        }
        if (!passwordManager.verify(request.password(), user.getHashedPassword())) {
            int userLoginAttempts = user.getLoginAttempts() + 1;
            user.setLoginAttempts(userLoginAttempts);
            if (userLoginAttempts >= MAX_LOGIN_ATTEMPTS) {
                user.setBlocked(true);
                userRepository.save(user);
                throw new BlockedAccountException();
            }
            userRepository.save(user);
            throw new LoginException();
        }
        user.setLoginAttempts(0);
        user.setLastActivity(LocalDateTime.now());
        userRepository.save(user);
    }

    private void saveSession(LoginRequest request,
                            HttpServletRequest httpServletRequest,
                            HttpServletResponse httpServletResponse) {
        if (httpServletRequest.getSession(false) != null) {
            httpServletRequest.changeSessionId();   // protects against session fixation
        }

        Authentication auth = UsernamePasswordAuthenticationToken.authenticated(
                request.username(), null, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        SecurityContext context = SecurityContextHolder.createEmptyContext(); // info who's logged in
        context.setAuthentication(auth);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, httpServletRequest, httpServletResponse);
    }

}
