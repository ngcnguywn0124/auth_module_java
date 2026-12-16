package com.base.demo_auth_module.modules.session.entity;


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

import java.net.InetAddress;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_sessions")
public class AuthSession {
    @Id @GeneratedValue private UUID id;
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;
    @Column(name = "session_name", length = 150) private String sessionName;
    @Column(name = "device_id", length = 255) private String deviceId;
    @Column(name = "device_type", length = 30) private String deviceType;
    @JdbcTypeCode(SqlTypes.INET)
    @Column(name = "ip_address", columnDefinition = "inet")
    private InetAddress ipAddress;
    @Column(name = "user_agent", columnDefinition = "text") private String userAgent;
    @Column(name = "created_at", nullable = false) private Instant createdAt;
    @Column(name = "last_used_at", nullable = false) private Instant lastUsedAt;
    @Column(name = "absolute_expires_at", nullable = false) private Instant absoluteExpiresAt;
    @Column(name = "revoked_at") private Instant revokedAt;
    @Column(name = "revoke_reason", length = 100) private String revokeReason;

    protected AuthSession() { }
    public AuthSession(User user, String sessionName, String deviceId, String deviceType,
                       InetAddress ipAddress, String userAgent, Instant now, Instant absoluteExpiresAt) {
        this.user = user;
        this.sessionName = sessionName;
        this.deviceId = deviceId;
        this.deviceType = deviceType;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
        this.createdAt = now;
        this.lastUsedAt = now;
        this.absoluteExpiresAt = absoluteExpiresAt;
    }
    public UUID getId() { return id; }
    public User getUser() { return user; }
    public String getSessionName() { return sessionName; }
    public String getDeviceType() { return deviceType; }
    public InetAddress getIpAddress() { return ipAddress; }
    public String getUserAgent() { return userAgent; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public Instant getAbsoluteExpiresAt() { return absoluteExpiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public String getRevokeReason() { return revokeReason; }
    public boolean isRevoked() { return revokedAt != null; }
    public void markUsed(Instant now) { this.lastUsedAt = now; }
    public void revoke(Instant now, String reason) { this.revokedAt = now; this.revokeReason = reason; }
}
