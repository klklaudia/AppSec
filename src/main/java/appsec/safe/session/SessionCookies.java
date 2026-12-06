package appsec.safe.session;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

/**
 * Builds the session cookie.
 * HttpOnly: JavaScript (and so XSS) cannot read it.
 * Secure: sent only over HTTPS (browsers treat http://localhost as secure, so local testing still works).
 * SameSite=Strict: never sent with requests started by other sites, which blocks CSRF on logout and /me.
 * No Max-Age: the cookie disappears when the browser is closed; the server enforces the real timeouts.
 */
@Component
public class SessionCookies {

    public static final String NAME = "SAFE_SESSION";

    private final boolean secure;

    public SessionCookies(@Value("${appsec.session.cookie-secure:true}") boolean secure) {
        this.secure = secure;
    }

    public ResponseCookie create(String rawToken) {
        return base(rawToken).build();
    }

    /** Tells the browser to delete the cookie. */
    public ResponseCookie clear() {
        return base("").maxAge(0).build();
    }

    private ResponseCookie.ResponseCookieBuilder base(String value) {
        return ResponseCookie.from(NAME, value)
                .httpOnly(true)
                .secure(secure)
                .sameSite("Strict")
                .path("/");
    }
}
