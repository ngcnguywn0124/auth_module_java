package com.base.demo_auth_module.modules.audit.repository;


import com.base.demo_auth_module.modules.audit.entity.AuditLog;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface AuditLogRepository extends JpaRepository<AuditLog, UUID> { }
