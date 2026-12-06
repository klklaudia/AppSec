package appsec.safe.repository;

import appsec.safe.entity.SessionEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface SessionRepository extends JpaRepository<SessionEntity, Integer> {

    /** Loads the user together with the session (open-in-view is disabled, so lazy loading would fail later). */
    @Query("select s from SessionEntity s join fetch s.user where s.sessionTokenHash = :hash")
    Optional<SessionEntity> findWithUserByTokenHash(@Param("hash") String hash);
}
