package com.base.demo_auth_module.modules.mfa.repository;

import com.base.demo_auth_module.modules.mfa.entity.UserMfaFactor;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface UserMfaFactorRepository extends JpaRepository<UserMfaFactor, UUID> {
    List<UserMfaFactor> findAllByUser_IdOrderByCreatedAtDesc(UUID userId);
}
