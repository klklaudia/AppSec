package appsec.safe.email;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.scheduling.annotation.Async;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Async
@Service
@RequiredArgsConstructor
public class EmailService {

    private final JavaMailSender mailSender;

    @Value("${appsec.mail.from}")
    private String from;

    @Value("${appsec.activation.base-url}")
    private String baseUrl;

    @Value("${appsec.activation.token-ttl-minutes}")
    private long ttlMinutes;

    @Value("${appsec.reset.base-url:http://localhost:8080/reset-password.html}")
    private String resetBaseUrl;

    public void sendActivationEmail(String to, String rawToken) {
        String link = baseUrl + "?token=" + rawToken;

        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject("Activate your account");
        message.setText(
                "Welcome!\n\n"
                        + "Click the link below to activate your account:\n"
                        + link + "\n\n"
                        + "The link is valid for " + ttlMinutes + " minutes.\n"
                        + "If you did not register, ignore this message.");

        mailSender.send(message);
    }

    public void sendPasswordResetEmail(String to, String rawToken, long validMinutes) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject("Reset your password");
        message.setText(
                "Click the link below to set a new password:\n"
                        + resetBaseUrl + "?token=" + rawToken + "\n\n"
                        + "The link is valid for " + validMinutes + " minutes and works only once.\n"
                        + "If you did not ask for a password reset, ignore this message.");
        mailSender.send(message);
    }

    public void sendInfoAccountActive(String to) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject("Activated account");
        message.setText(
                """
                        Hello!
                        
                        Your email was provided to send the activation link. \
                        However, your account is already active and you can log in.
                        """);
        mailSender.send(message);
    }
}
