package appsec.safe.registration;

import appsec.safe.captcha.CaptchaService;
import appsec.safe.email.EmailService;
import appsec.safe.entity.UserEntity;
import appsec.safe.repository.TokenRepository;
import appsec.safe.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class RegistrationControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TokenRepository tokenRepository;

    // External effects are mocked: tests must not send e-mails or depend on solving a real challenge.
    // The real ALTCHA verification is covered by CaptchaServiceTest.
    @MockitoBean
    private EmailService emailService;

    @MockitoBean
    private CaptchaService captchaService;

    @BeforeEach
    void setUp() {
        // Tokens reference users (FK), so they have to be deleted first.
        tokenRepository.deleteAll();
        userRepository.deleteAll();
        when(captchaService.verify(eq("valid-captcha"), any())).thenReturn(true);
    }

    private static String json(String username, String email, String password) {
        return json(username, email, password, "valid-captcha");
    }

    private static String json(String username, String email, String password, String captcha) {
        return """
                {"username":"%s","email":"%s","password":"%s","captchaResponse":"%s"}
                """.formatted(username, email, password, captcha);
    }

    private org.springframework.test.web.servlet.ResultActions register(String body) throws Exception {
        return mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON, MediaType.TEXT_HTML)
                .content(body));
    }

    @Test
    void validRegistrationCreatesInactiveUserWithHashedPassword() throws Exception {
        register(json("alice1", "Alice@Example.com", "Secret123"))
                .andExpect(status().isCreated())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON));

        UserEntity user = userRepository.findByUsername("alice1").orElseThrow();
        assertFalse(user.isActive());
        assertTrue(user.getHashedPassword().startsWith("$argon2id$"));
        assertTrue(user.getEmail().equals("alice@example.com"));
        assertTrue(tokenRepository.findTopByUserOrderByCreatedAtDesc(user).isPresent());
        verify(emailService).sendActivationEmail(eq("alice@example.com"), anyString());
    }

    @Test
    void failedCaptchaBlocksRegistration() throws Exception {
        register(json("eve123", "eve@example.com", "Secret123", "wrong-captcha"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0]", containsString("CAPTCHA")));

        assertFalse(userRepository.existsByUsername("eve123"));
        verify(emailService, never()).sendActivationEmail(anyString(), anyString());
    }

    @Test
    void missingCaptchaIsRejectedByValidation() throws Exception {
        register("""
                {"username":"frank1","email":"frank@example.com","password":"Secret123"}
                """)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors", hasItem(containsString("captchaResponse"))));

        assertFalse(userRepository.existsByUsername("frank1"));
    }

    @Test
    void invalidInputIsRejectedByServerSideValidation() throws Exception {
        register(json("<script>", "not-an-email", "short"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.errors", hasItem(containsString("username"))))
                .andExpect(jsonPath("$.errors", hasItem(containsString("email"))))
                .andExpect(jsonPath("$.errors", hasItem(containsString("password"))));
    }

    @Test
    void weakPasswordIsRejected() throws Exception {
        register(json("bob123", "bob@example.com", "bob123bob"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void repeatedRegistrationOfSameAccountIsRejected() throws Exception {
        register(json("carol1", "carol@example.com", "Secret123")).andExpect(status().isCreated());

        // A not-yet-activated account is not created twice; the user gets the activation link resent instead.
        register(json("carol1", "carol@example.com", "Secret123"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errors[0]", containsString("already taken")));
    }

    @Test
    void takenUsernameAndEmailAreRejected() throws Exception {
        register(json("dave1", "dave@example.com", "Secret123")).andExpect(status().isCreated());

        register(json("dave1", "other@example.com", "Secret123")).andExpect(status().isConflict());
        register(json("dave2", "dave@example.com", "Secret123")).andExpect(status().isConflict());
    }

    @Test
    void malformedJsonGivesBadRequest() throws Exception {
        register("{not json").andExpect(status().isBadRequest());
    }
}
