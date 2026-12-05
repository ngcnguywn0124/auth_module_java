package com.base.demo_auth_module.modules.auth.service;

import java.time.Duration;

public interface RateLimitService {
    boolean allow(String bucket, String identity, int limit, Duration window);
    void removeExpiredBuckets();
}
