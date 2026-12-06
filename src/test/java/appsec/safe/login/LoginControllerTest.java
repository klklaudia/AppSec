package appsec.safe.login;

import appsec.safe.activation.token.TokenUtil;
import appsec.safe.captcha.CaptchaService;
import appsec.safe.email.EmailService;
import appsec.safe.entity.SessionEntity;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.SessionRepository;
import appsec.safe.repository.TokenRepository;
import appsec.safe.repository.UserRepository;
import appsec.safe.security.PasswordManager;
import appsec.safe.session.SessionCookies;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.time.LocalDateTime;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class LoginControllerTest {

    private static final String PASSWORD = "Secret123";

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private TokenRepository tokenRepository;
    @Autowired private SessionRepository sessionRepository;
    @Autowired private PasswordManager passwordManager;

    @MockitoBean private EmailService emailService;
    @MockitoBean private CaptchaService captchaService;

    @BeforeEach
    void setUp() {
        cleanDatabase();
        when(captchaService.verify(eq("valid-captcha"), any())).thenReturn(true);
        createUser("alice1", "alice@example.com", true);
        createUser("inactive1", "inactive@example.com", false);
    }

    @AfterEach
    void tearDown() {
        // Sessions reference users; other test classes delete users and must not hit the FK.
        cleanDatabase();
    }

    private void cleanDatabase() {
        sessionRepository.deleteAll();
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    private void createUser(String username, String email, boolean active) {
        userRepository.save(UserEntity.builder()
                .username(username)
                .email(email)
                .hashedPassword(passwordManager.hash(PASSWORD))
                .active(active)
                .build());
    }

    private ResultActions login(String username, String password, String captcha, Cookie... cookies) throws Exception {
        var request = post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON)
                .content("""
                        {"username":"%s","password":"%s","captchaResponse":"%s"}
                        """.formatted(username, password, captcha));
        if (cookies.length > 0) {
            request.cookie(cookies);
        }
        return mockMvc.perform(request);
    }

    /** Logs in and returns the session cookie the server set. */
    private Cookie loginAndGetCookie(Cookie... previous) throws Exception {
        String setCookie = login("alice1", PASSWORD, "valid-captcha", previous)
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeader(HttpHeaders.SET_COOKIE);
        Matcher m = Pattern.compile(SessionCookies.NAME + "=([^;]+)").matcher(setCookie);
        assertTrue(m.find(), "session cookie expected");
        return new Cookie(SessionCookies.NAME, m.group(1));
    }

    @Test
    void validLoginCreatesSessionWithSecureCookie() throws Exception {
        login("alice1", PASSWORD, "valid-captcha")
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString(SessionCookies.NAME + "=")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Secure")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("SameSite=Strict")));

        assertEquals(1, sessionRepository.count());
    }

    @Test
    void databaseStoresOnlyTheHashOfTheSessionToken() throws Exception {
        Cookie cookie = loginAndGetCookie();

        SessionEntity session = sessionRepository.findAll().getFirst();
        assertEquals(TokenUtil.sha256(cookie.getValue()), session.getSessionTokenHash());
        assertFalse(session.getSessionTokenHash().contains(cookie.getValue()));
    }

    @Test
    void sessionGivesAccessToCurrentUser() throws Exception {
        Cookie cookie = loginAndGetCookie();

        mockMvc.perform(get("/api/auth/me").cookie(cookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice1"));
    }

    @Test
    void withoutSessionAccessIsDenied() throws Exception {
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/me").cookie(new Cookie(SessionCookies.NAME, "forged-token")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void wrongPasswordUnknownUserAndInactiveAccountGetTheSameAnswer() throws Exception {
        for (String[] attempt : new String[][]{
                {"alice1", "Wrong1234"},      // wrong password
                {"nobody1", PASSWORD},        // user does not exist
                {"inactive1", PASSWORD}}) {   // correct password, account not activated
            login(attempt[0], attempt[1], "valid-captcha")
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.message").value(LoginService.INVALID_CREDENTIALS))
                    .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE));
        }
        assertEquals(0, sessionRepository.count());
    }

    @Test
    void failedCaptchaBlocksLogin() throws Exception {
        login("alice1", PASSWORD, "wrong-captcha")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("CAPTCHA")));
        assertEquals(0, sessionRepository.count());
    }

    @Test
    void invalidInputIsRejectedByValidation() throws Exception {
        login("<script>", "", "").andExpect(status().isBadRequest());
    }

    @Test
    void logoutDestroysSessionAndDeletesCookie() throws Exception {
        Cookie cookie = loginAndGetCookie();

        mockMvc.perform(post("/api/auth/logout").cookie(cookie))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

        assertTrue(sessionRepository.findAll().getFirst().isRevoked());
        // The old token is useless even if someone copied it before logout.
        mockMvc.perform(get("/api/auth/me").cookie(cookie)).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutWithoutSessionIsHarmless() throws Exception {
        mockMvc.perform(post("/api/auth/logout")).andExpect(status().isOk());
    }

    @Test
    void newLoginReplacesPreviousSession() throws Exception {
        Cookie first = loginAndGetCookie();
        Cookie second = loginAndGetCookie(first);

        assertFalse(first.getValue().equals(second.getValue()));
        mockMvc.perform(get("/api/auth/me").cookie(first)).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/me").cookie(second)).andExpect(status().isOk());
    }

    @Test
    void idleSessionExpires() throws Exception {
        Cookie cookie = loginAndGetCookie();
        SessionEntity session = sessionRepository.findAll().getFirst();
        session.setLastActivityAt(LocalDateTime.now().minusMinutes(16));
        sessionRepository.save(session);

        mockMvc.perform(get("/api/auth/me").cookie(cookie)).andExpect(status().isUnauthorized());
        assertTrue(sessionRepository.findAll().getFirst().isRevoked());
    }

    @Test
    void sessionExpiresAfterAbsoluteTimeoutEvenWhenActive() throws Exception {
        Cookie cookie = loginAndGetCookie();
        SessionEntity session = sessionRepository.findAll().getFirst();
        session.setExpiresAt(LocalDateTime.now().minusMinutes(1));
        sessionRepository.save(session);

        mockMvc.perform(get("/api/auth/me").cookie(cookie)).andExpect(status().isUnauthorized());
    }
}
