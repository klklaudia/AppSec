package appsec.safe.captcha;

import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Issues ALTCHA challenges to the widget (its {@code challenge} attribute points here). */
@RestController
@RequiredArgsConstructor
public class CaptchaController {

    private final CaptchaService captchaService;

    @GetMapping(path = "/api/captcha/challenge", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> challenge() {
        // Every challenge is single-use, so it must never be cached.
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(captchaService.createChallengeJson());
    }
}
