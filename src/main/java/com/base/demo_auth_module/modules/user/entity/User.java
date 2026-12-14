package com.base.demo_auth_module.modules.user.entity;


import com.base.demo_auth_module.modules.rbac.entity.Role;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User {
    @Id
    @GeneratedValue
    private UUID id;

    @Column(name = "email", nullable = false, unique = true, columnDefinition = "citext")
    private String email;

    @Column(name = "password_hash", length = 255)
    private String passwordHash;

    @Column(name = "full_name", nullable = false, length = 150)
    private String fullName;

    @Column(name = "phone_number", length = 16)
    private String phoneNumber;

    @Column(name = "avatar_url", columnDefinition = "text")
    private String avatarUrl;

    @Column(name = "status", nullable = false, length = 30)
    private String status;

    @Column(name = "email_verified_at")
    private Instant emailVerifiedAt;

    @Column(name = "phone_verified_at")
    private Instant phoneVerifiedAt;

    @Column(name = "failed_login_attempts", nullable = false)
    private int failedLoginAttempts;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    @Column(name = "password_changed_at")
    private Instant passwordChangedAt;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    @Column(name = "last_seen_at")
    private Instant lastSeenAt;

    @Column(name = "terms_accepted_at")
    private Instant termsAcceptedAt;

    @Column(name = "terms_version", length = 50)
    private String termsVersion;

    @Column(name = "deleted_at")
    private Instant deletedAt;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    @Column(name = "created_by")
    private UUID createdBy;

    @Column(name = "updated_by")
    private UUID updatedBy;

    @Column(name = "created_at", insertable = false, updatable = false, nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", insertable = false, updatable = false, nullable = false)
    private Instant updatedAt;

    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id"))
    private Set<Role> roles = new LinkedHashSet<>();

    protected User() { }

    public User(String email, String passwordHash, String fullName, String status) {
        this.email = email;
        this.passwordHash = passwordHash;
        this.fullName = fullName;
        this.status = status;
    }

    public UUID getId() { return id; }
    public String getEmail() { return email; }
    public String getPasswordHash() { return passwordHash; }
    public String getFullName() { return fullName; }
    public String getStatus() { return status; }
    public Instant getEmailVerifiedAt() { return emailVerifiedAt; }
    public int getFailedLoginAttempts() { return failedLoginAttempts; }
    public Instant getLockedUntil() { return lockedUntil; }
    public Instant getPasswordChangedAt() { return passwordChangedAt; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public Instant getPhoneVerifiedAt() { return phoneVerifiedAt; }
    public Instant getDeletedAt() { return deletedAt; }
    public long getVersion() { return version; }
    public Set<Role> getRoles() { return roles; }
    public void setEmailVerifiedAt(Instant emailVerifiedAt) { this.emailVerifiedAt = emailVerifiedAt; }
    public void addRole(Role role) { this.roles.add(role); }
    public void activate(Instant verifiedAt) { this.emailVerifiedAt = verifiedAt; this.status = "ACTIVE"; }
    public void changePassword(String encodedPassword, Instant changedAt) {
        this.passwordHash = encodedPassword;
        this.passwordChangedAt = changedAt;
    }
    public void clearFailedLoginAttempts(Instant loginAt) {
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
        this.status = "ACTIVE";
        this.lastLoginAt = loginAt;
    }
    public boolean recordFailedLogin(Instant now, int maxAttempts, Instant lockUntil) {
        this.failedLoginAttempts++;
        if (failedLoginAttempts >= maxAttempts) {
            this.status = "LOCKED";
            this.lockedUntil = lockUntil;
            return true;
        }
        return false;
    }
    public boolean unlockIfExpired(Instant now) {
        if ("LOCKED".equals(status) && lockedUntil != null && !lockedUntil.isAfter(now)) {
            this.status = "ACTIVE";
            this.failedLoginAttempts = 0;
            this.lockedUntil = null;
            return true;
        }
        return false;
    }
}
