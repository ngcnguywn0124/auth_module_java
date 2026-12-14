package com.base.demo_auth_module.modules.mfa.entity;

import com.base.demo_auth_module.modules.user.entity.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "user_mfa_factors")
public class UserMfaFactor {
    @Id
    @GeneratedValue
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "factor_type", nullable = false, length = 20)
    private String factorType = "TOTP";

    @Column(name = "secret_encrypted", nullable = false, columnDefinition = "text")
    private String encryptedSecret;

    @Column(name = "encryption_key_id", nullable = false, length = 100)
    private String encryptionKeyId;

    @Column(length = 100)
    private String label;

    @Column(name = "is_primary", nullable = false)
    private boolean primary;

    @Column(name = "verified_at")
    private Instant verifiedAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "last_used_timestep")
    private Long lastUsedTimestep;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected UserMfaFactor() { }

    public UUID getId() { return id; }
    public User getUser() { return user; }
    public String getFactorType() { return factorType; }
    public String getEncryptionKeyId() { return encryptionKeyId; }
    public String getLabel() { return label; }
    public boolean isPrimary() { return primary; }
    public Instant getVerifiedAt() { return verifiedAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public Long getLastUsedTimestep() { return lastUsedTimestep; }
}
