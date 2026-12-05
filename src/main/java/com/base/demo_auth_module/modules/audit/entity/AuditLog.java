package com.base.demo_auth_module.modules.audit.entity;


import com.base.demo_auth_module.modules.user.entity.User;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Entity
@Table(name = "audit_logs")
public class AuditLog {
    @Id @GeneratedValue private UUID id;
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "actor_id")
    private User actor;
    @Column(name = "actor_email", columnDefinition = "citext") private String actorEmail;
    @Column(nullable = false, length = 120) private String action;
    @Column(name = "target_type", length = 100) private String targetType;
    @Column(name = "target_id", length = 255) private String targetId;
    @Column(columnDefinition = "text") private String description;
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> metadata;
    @Column(name = "request_id", length = 100) private String requestId;
    @Column(name = "created_at", nullable = false) private Instant createdAt;

    protected AuditLog() { }
    public AuditLog(User actor, String actorEmail, String action, String targetType,
                    String targetId, String description, Map<String, Object> metadata, Instant createdAt) {
        this.actor = actor;
        this.actorEmail = actorEmail;
        this.action = action;
        this.targetType = targetType;
        this.targetId = targetId;
        this.description = description;
        this.metadata = metadata;
        this.createdAt = createdAt;
    }
}
