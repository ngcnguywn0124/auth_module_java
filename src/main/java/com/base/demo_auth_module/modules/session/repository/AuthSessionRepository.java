package com.base.demo_auth_module.modules.session.repository;


import com.base.demo_auth_module.modules.session.entity.AuthSession;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface AuthSessionRepository extends JpaRepository<AuthSession, UUID> {
    java.util.List<AuthSession> findAllByUser_IdOrderByLastUsedAtDesc(UUID userId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from AuthSession s join fetch s.user where s.id = :id")
    Optional<AuthSession> findByIdForUpdate(@Param("id") UUID id);

    @Query("select (count(s) > 0) from AuthSession s where s.id = :id and s.user.id = :userId and s.revokedAt is null and s.absoluteExpiresAt > CURRENT_TIMESTAMP and s.lastUsedAt > :idleCutoff")
    boolean isActiveForUser(@Param("id") UUID id, @Param("userId") UUID userId,
                            @Param("idleCutoff") java.time.Instant idleCutoff);
}
