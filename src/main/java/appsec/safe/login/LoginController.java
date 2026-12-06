package appsec.safe.login;

import appsec.safe.captcha.CaptchaService;
import appsec.safe.common.ApiResponse;
import appsec.safe.entity.UserEntity;
import appsec.safe.session.SessionCookies;
import appsec.safe.session.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping(path = "/api/auth", produces = MediaType.APPLICATION_JSON_VALUE)
@RequiredArgsConstructor
public class LoginController {

    private final CaptchaService captchaService;
    private final LoginService loginService;
    private final SessionService sessionService;
    private final SessionCookies sessionCookies;

    public record CurrentUser(String username, String email) {}

    @PostMapping(path = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<ApiResponse> login(
            @Valid @RequestBody LoginRequest request,
            @CookieValue(name = SessionCookies.NAME, required = false) String previousToken,
            HttpServletRequest httpRequest) {

        String clientIp = httpRequest.getRemoteAddr();
        // CAPTCHA first: no database lookup or password hashing for bots.
        if (!captchaService.verify(request.captchaResponse(), clientIp)) {
            throw new AuthException(HttpStatus.BAD_REQUEST, "CAPTCHA verification failed. Please try again.");
        }

        UserEntity user = loginService.authenticate(request.username(), request.password(), clientIp);

        // Session fixation protection: a session that existed before login is destroyed,
        // the user always gets a brand-new token.
        sessionService.revoke(previousToken);
        String token = sessionService.create(user, clientIp, httpRequest.getHeader(HttpHeaders.USER_AGENT));

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, sessionCookies.create(token).toString())
                .cacheControl(CacheControl.noStore())
                .body(new ApiResponse("Logged in.", List.of()));
    }

    /** Destroys the session on the server and deletes the cookie. Safe to call more than once. */
    @PostMapping("/logout")
    public ResponseEntity<ApiResponse> logout(
            @CookieValue(name = SessionCookies.NAME, required = false) String token) {
        sessionService.revoke(token);
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, sessionCookies.clear().toString())
                .cacheControl(CacheControl.noStore())
                .body(new ApiResponse("You have been logged out.", List.of()));
    }

    /** Returns the logged-in user; 401 when there is no valid session. */
    @GetMapping("/me")
    public ResponseEntity<CurrentUser> me(
            @CookieValue(name = SessionCookies.NAME, required = false) String token) {
        SessionService.SessionUser user = sessionService.validate(token)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED,
                        "Your session has expired or you are not logged in. Please log in again."));
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new CurrentUser(user.username(), user.email()));
    }
}
