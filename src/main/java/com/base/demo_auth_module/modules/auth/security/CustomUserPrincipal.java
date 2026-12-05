package com.base.demo_auth_module.modules.auth.security;


import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.user.entity.User;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.UUID;

public final class CustomUserPrincipal implements UserDetails {
    private final User user;
    private final Collection<? extends GrantedAuthority> authorities;
    private UUID sessionId;

    public CustomUserPrincipal(User user) {
        this.user = user;
        this.authorities = user.getRoles().stream()
                .flatMap(role -> java.util.stream.Stream.concat(
                        java.util.stream.Stream.of(role.getCode()),
                        role.getPermissions().stream().map(Permission::getCode)))
                .distinct()
                .map(SimpleGrantedAuthority::new)
                .toList();
    }

    public UUID getId() { return user.getId(); }
    public String getStatus() { return user.getStatus(); }
    public String getFullName() { return user.getFullName(); }
    public UUID getSessionId() { return sessionId; }
    public void setSessionId(UUID sessionId) { this.sessionId = sessionId; }
    public User user() { return user; }
    @Override public Collection<? extends GrantedAuthority> getAuthorities() { return authorities; }
    @Override public String getPassword() { return user.getPasswordHash(); }
    @Override public String getUsername() { return user.getEmail(); }
    @Override public boolean isAccountNonExpired() { return !"DELETED".equals(user.getStatus()); }
    @Override public boolean isAccountNonLocked() {
        return !"LOCKED".equals(user.getStatus())
                && (user.getLockedUntil() == null || user.getLockedUntil().isBefore(java.time.Instant.now()));
    }
    @Override public boolean isCredentialsNonExpired() { return true; }
    @Override public boolean isEnabled() {
        return "ACTIVE".equals(user.getStatus()) && user.getEmailVerifiedAt() != null;
    }
}
