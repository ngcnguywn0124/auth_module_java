package com.base.demo_auth_module.modules.session.service;

import com.base.demo_auth_module.modules.session.entity.AuthSession;

public interface RefreshWorkflow {
    Rotation rotate(String rawToken);
    boolean revoke(String rawToken, String reason);

    enum RejectReason { INVALID, EXPIRED, REVOKED, REUSE_DETECTED }
    record Rotation(AuthSession session, String rawRefreshToken, String accessToken, RejectReason rejection) {
        public static Rotation rejected(RejectReason reason) { return new Rotation(null, null, null, reason); }
        public static Rotation success(AuthSession session, String token, String access) {
            return new Rotation(session, token, access, null);
        }
        public boolean isSuccessful() { return rejection == null; }
    }
}
