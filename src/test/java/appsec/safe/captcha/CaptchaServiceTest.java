package appsec.safe.captcha;

import org.altcha.altcha.v2.Altcha;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaptchaServiceTest {

    private static final String SECRET = "test-altcha-hmac-secret-0123456789abcdef";
    private static final String KEY_SECRET = "test-altcha-key-secret-0123456789abcdef";

    // Low work factor so the solver in the test finishes instantly.
    private final CaptchaService captchaService = new CaptchaService(SECRET, KEY_SECRET, 1, 0, 10, 600);

    /** Does what the browser widget does: solve the challenge and build the base64 payload. */
    private static String solve(String challengeJson) throws Exception {
        JSONObject json = new JSONObject(challengeJson);
        JSONObject params = json.getJSONObject("parameters");
        Altcha.Challenge challenge = new Altcha.Challenge(new Altcha.ChallengeParameters(
                params.getString("algorithm"), params.getString("nonce"), params.getString("salt"),
                params.getInt("cost"), params.getInt("keyLength"), params.getString("keyPrefix"),
                params.optString("keySignature", null), null, null,
                params.has("expiresAt") ? params.getLong("expiresAt") : null, null),
                json.getString("signature"));

        Altcha.Solution solution = Altcha.solveChallenge(challenge, Altcha.kdf(challenge.parameters().algorithm()));
        JSONObject payload = new JSONObject()
                .put("challenge", json)
                .put("solution", new JSONObject()
                        .put("counter", solution.counter())
                        .put("derivedKey", solution.derivedKey()));
        return Base64.getEncoder().encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void solvedChallengeIsAcceptedOnlyOnce() throws Exception {
        String payload = solve(captchaService.createChallengeJson());

        assertTrue(captchaService.verify(payload, "127.0.0.1"));
        assertFalse(captchaService.verify(payload, "127.0.0.1"), "replayed payload must be rejected");
    }

    @Test
    void challengeSignedWithAnotherSecretIsRejected() throws Exception {
        CaptchaService attacker = new CaptchaService(
                "attacker-hmac-secret-0123456789abcdefgh", "attacker-key-secret-0123456789abcdefgh", 1, 0, 10, 600);
        String forged = solve(attacker.createChallengeJson());

        assertFalse(captchaService.verify(forged, "127.0.0.1"));
    }

    @Test
    void wrongSolutionIsRejected() throws Exception {
        String payload = solve(captchaService.createChallengeJson());
        JSONObject json = new JSONObject(new String(Base64.getDecoder().decode(payload), StandardCharsets.UTF_8));
        json.getJSONObject("solution").put("derivedKey", "00".repeat(32));
        String tampered = Base64.getEncoder().encodeToString(json.toString().getBytes(StandardCharsets.UTF_8));

        assertFalse(captchaService.verify(tampered, "127.0.0.1"));
    }

    @Test
    void garbageAndEmptyPayloadsAreRejected() {
        assertFalse(captchaService.verify(null, "127.0.0.1"));
        assertFalse(captchaService.verify("", "127.0.0.1"));
        assertFalse(captchaService.verify("not-base64!!", "127.0.0.1"));
    }

    @Test
    void shortSecretFailsFast() {
        assertThrows(IllegalStateException.class, () -> new CaptchaService("short", KEY_SECRET, 1, 0, 10, 600));
    }
}
