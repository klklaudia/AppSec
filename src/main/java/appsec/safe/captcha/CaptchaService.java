package appsec.safe.captcha;

import lombok.extern.slf4j.Slf4j;
import org.altcha.altcha.v2.Altcha;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * ALTCHA: self-hosted proof-of-work CAPTCHA. No third-party service is contacted.
 *
 * <p>Flow: the browser fetches a challenge signed with our HMAC secret, the widget
 * brute-forces a counter until the derived key matches the required prefix, and sends
 * the solution with the form. The server checks the signature, expiry and solution,
 * and accepts each challenge only once (replay protection).</p>
 */
@Slf4j
@Service
public class CaptchaService {

    /** PBKDF2 runs natively in the browser (Web Crypto), so solving takes about a second. */
    private static final String ALGORITHM = "PBKDF2/SHA-256";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final String hmacSecret;
    private final String hmacKeySecret;
    private final int cost;
    private final int minCounter;
    private final int maxCounter;
    private final long expiresInSeconds;

    /** Signatures of challenges that were already used, with their expiry time. */
    private final Map<String, Instant> usedChallenges = new ConcurrentHashMap<>();

    public CaptchaService(@Value("${appsec.captcha.hmac-secret}") String hmacSecret,
                          @Value("${appsec.captcha.hmac-key-secret}") String hmacKeySecret,
                          @Value("${appsec.captcha.cost:5000}") int cost,
                          @Value("${appsec.captcha.min-counter:5000}") int minCounter,
                          @Value("${appsec.captcha.max-counter:10000}") int maxCounter,
                          @Value("${appsec.captcha.expires-in-seconds:600}") long expiresInSeconds) {
        requireSecret("appsec.captcha.hmac-secret", hmacSecret);
        requireSecret("appsec.captcha.hmac-key-secret", hmacKeySecret);
        if (minCounter < 0 || maxCounter <= minCounter) {
            throw new IllegalStateException("appsec.captcha: max-counter must be greater than min-counter.");
        }
        this.hmacSecret = hmacSecret;
        this.hmacKeySecret = hmacKeySecret;
        this.cost = cost;
        this.minCounter = minCounter;
        this.maxCounter = maxCounter;
        this.expiresInSeconds = expiresInSeconds;
    }

    /**
     * Creates a signed challenge (deterministic mode): the server picks a random counter,
     * derives the expected key prefix and signs the derived key, so verification later is
     * a fast HMAC check without re-running PBKDF2.
     */
    public String createChallengeJson() {
        try {
            int counter = minCounter + RANDOM.nextInt(maxCounter - minCounter);
            Altcha.Challenge challenge = Altcha.createChallenge(new Altcha.CreateChallengeOptions()
                    .algorithm(ALGORITHM)
                    .cost(cost)
                    .counter(counter)
                    .expiresInSeconds(expiresInSeconds)
                    .hmacSignatureSecret(hmacSecret)
                    .hmacKeySignatureSecret(hmacKeySecret));
            return challenge.toJson();
        } catch (Exception ex) {
            throw new IllegalStateException("Could not create ALTCHA challenge.", ex);
        }
    }

    /**
     * Verifies the base64 payload produced by the widget. Fails closed: any parsing or
     * verification error means "not verified".
     */
    public boolean verify(String payload, String clientIp) {
        if (payload == null || payload.isBlank()) {
            return false;
        }
        try {
            Altcha.Payload parsed = Altcha.parsePayload(payload);
            Altcha.VerifySolutionResult result = Altcha.verifySolution(
                    parsed.challenge(), parsed.solution(), hmacSecret, hmacKeySecret, null, null);

            if (!result.verified()) {
                log.warn("CAPTCHA rejected for ip={} expired={} invalidSignature={} invalidSolution={}",
                        clientIp, result.expired(), result.invalidSignature(), result.invalidSolution());
                return false;
            }
            return markAsUsed(parsed.challenge().signature());
        } catch (Exception ex) {
            log.warn("CAPTCHA payload could not be verified for ip={}: {}", clientIp, ex.getMessage());
            return false;
        }
    }

    /**
     * A solved challenge stays valid until it expires, so without this check one solution
     * could be replayed for many registrations. Each signature is accepted only once.
     * (In-memory store: enough for a single application instance.)
     */
    private boolean markAsUsed(String signature) {
        Instant now = Instant.now();
        usedChallenges.values().removeIf(expiry -> expiry.isBefore(now));
        boolean firstUse = usedChallenges.putIfAbsent(signature, now.plusSeconds(expiresInSeconds)) == null;
        if (!firstUse) {
            log.warn("CAPTCHA replay attempt rejected");
        }
        return firstUse;
    }

    private static void requireSecret(String name, String value) {
        if (value == null || value.length() < 32) {
            throw new IllegalStateException(name + " must be set (min. 32 characters).");
        }
    }
}
