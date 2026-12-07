package appsec.safe.login;

import appsec.safe.captcha.CaptchaService;
import appsec.safe.common.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class LoginController {

    private final LoginService loginService;
    private final SecurityContextRepository securityContextRepository;
    private final CaptchaService captchaService;

    @PostMapping(path = "/login")
    public ApiResponse login(@Valid @RequestBody LoginRequest request,
                             HttpServletRequest httpServletRequest,
                             HttpServletResponse httpServletResponse) {
        if (!captchaService.verify(request.captchaResponse(), httpServletRequest.getRemoteAddr())) {
            throw new LoginException();
            //throw new RuntimeException(HttpStatus.BAD_REQUEST, "CAPTCHA verification failed. Please try again.");
        }

        loginService.login(request);
        if (httpServletRequest.getSession(false) != null) {
            httpServletRequest.changeSessionId();   // protects against session fixation
        }
        Authentication auth = UsernamePasswordAuthenticationToken.authenticated(
                request.username(), null, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(auth);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, httpServletRequest, httpServletResponse);

        return new ApiResponse("Logged in.", List.of());
    }

}
