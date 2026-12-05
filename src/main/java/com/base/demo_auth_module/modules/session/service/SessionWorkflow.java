package com.base.demo_auth_module.modules.session.service;

import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.user.entity.User;

import java.net.InetAddress;

public interface SessionWorkflow {
    SessionCredentials create(User user, String deviceType, String sessionName,
                              InetAddress remoteAddress, String userAgent);
    static java.time.Instant min(java.time.Instant left, java.time.Instant right) {
        return left.isBefore(right) ? left : right;
    }
    record SessionCredentials(AuthSession session, String rawRefreshToken) { }
}
