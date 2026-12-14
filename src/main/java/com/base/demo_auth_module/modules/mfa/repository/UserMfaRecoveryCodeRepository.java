package com.base.demo_auth_module.modules.mfa.repository;

import com.base.demo_auth_module.modules.mfa.entity.UserMfaRecoveryCode;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface UserMfaRecoveryCodeRepository extends JpaRepository<UserMfaRecoveryCode, UUID> {
    List<UserMfaRecoveryCode> findAllByFactor_IdAndUsedAtIsNull(UUID factorId);
}
