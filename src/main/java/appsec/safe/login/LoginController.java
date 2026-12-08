package appsec.safe.login;

import appsec.safe.captcha.CaptchaService;
import appsec.safe.common.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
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
    private final CaptchaService captchaService;

    @PostMapping(path = "/login")
    public ApiResponse login(@Valid @RequestBody LoginRequest request,
                             HttpServletRequest httpServletRequest,
                             HttpServletResponse httpServletResponse) {
        if (!captchaService.verify(request.captchaResponse(), httpServletRequest.getRemoteAddr())) {
            throw new LoginException();
        }

        loginService.login(request, httpServletRequest, httpServletResponse);
        return new ApiResponse("Logged in.", List.of());
    }

}
