package com.base.demo_auth_module.modules.audit.repository;


import com.base.demo_auth_module.modules.audit.entity.AuditLog;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLog, Long> { }
