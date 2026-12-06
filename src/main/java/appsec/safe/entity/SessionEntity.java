package appsec.safe.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * Server-side login session. The browser only holds the random token in a cookie;
 * the database stores its SHA-256 hash, so a database leak does not reveal live sessions.
 */
@Entity
@Table(name = "sessions")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SessionEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "session_id")
    private Integer sessionId;

    @Column(name = "session_token_hash", length = 128, nullable = false, unique = true)
    private String sessionTokenHash;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private UserEntity user;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    /** Used for the idle timeout (15 minutes without requests). */
    @Column(name = "last_activity_at", nullable = false)
    private LocalDateTime lastActivityAt;

    /** Absolute timeout (8 hours after login), independent of activity. */
    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    @Column(name = "ip", length = 50, nullable = false)
    private String ip;

    @Column(name = "user_agent", length = 255)
    private String userAgent;

    /** Set on logout (or when a new login replaces this session); a revoked session is never accepted again. */
    @Column(name = "is_revoked", nullable = false)
    @Builder.Default
    private boolean revoked = false;
}
