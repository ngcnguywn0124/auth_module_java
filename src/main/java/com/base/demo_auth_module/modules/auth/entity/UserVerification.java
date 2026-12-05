package com.base.demo_auth_module.modules.auth.entity;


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
import java.util.UUID;

@Entity
@Table(name = "user_verifications")
public class UserVerification {
    @Id @GeneratedValue private UUID id;
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;
    @Column(nullable = false, length = 30) private String purpose;
    @Column(nullable = false, length = 20) private String method;
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "token_hash", nullable = false, unique = true, length = 64, columnDefinition = "char(64)")
    private String tokenHash;
    @Column(nullable = false) private short attempts;
    @Column(name = "max_attempts", nullable = false) private short maxAttempts;
    @Column(name = "created_at", nullable = false) private Instant createdAt;
    @Column(name = "expires_at", nullable = false) private Instant expiresAt;
    @Column(name = "used_at") private Instant usedAt;

    protected UserVerification() { }
    public UserVerification(User user, String purpose, String method, String tokenHash,
                            short maxAttempts, Instant createdAt, Instant expiresAt) {
        this.user = user;
        this.purpose = purpose;
        this.method = method;
        this.tokenHash = tokenHash;
        this.maxAttempts = maxAttempts;
        this.createdAt = createdAt;
        this.expiresAt = expiresAt;
    }
    public User getUser() { return user; }
    public String getPurpose() { return purpose; }
    public String getMethod() { return method; }
    public String getTokenHash() { return tokenHash; }
    public short getAttempts() { return attempts; }
    public short getMaxAttempts() { return maxAttempts; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getUsedAt() { return usedAt; }
    public void consume(Instant at) { this.usedAt = at; }
    public void countAttempt() { if (attempts < maxAttempts) attempts++; }
}
