package com.base.demo_auth_module.modules.auth.repository;


import com.base.demo_auth_module.modules.auth.entity.UserVerification;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface UserVerificationRepository extends JpaRepository<UserVerification, UUID> {
    @Query("select v from UserVerification v join fetch v.user where v.tokenHash = :hash and v.purpose = :purpose")
    Optional<UserVerification> findByHash(@Param("hash") String hash, @Param("purpose") String purpose);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select v from UserVerification v join fetch v.user where v.tokenHash = :hash and v.purpose = :purpose")
    Optional<UserVerification> findForUpdate(@Param("hash") String hash, @Param("purpose") String purpose);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select v from UserVerification v where v.user.id = :userId and v.purpose = :purpose and v.usedAt is null and v.revokedAt is null")
    Optional<UserVerification> findOpenForUpdate(@Param("userId") UUID userId, @Param("purpose") String purpose);

    @Modifying
    @Query("update UserVerification v set v.revokedAt = :now where v.user.id = :userId and v.purpose = :purpose and v.usedAt is null and v.revokedAt is null")
    int invalidateOpen(@Param("userId") UUID userId, @Param("purpose") String purpose, @Param("now") Instant now);
}
