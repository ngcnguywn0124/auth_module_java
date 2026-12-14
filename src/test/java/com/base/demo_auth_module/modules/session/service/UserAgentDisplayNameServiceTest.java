package com.base.demo_auth_module.modules.session.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class UserAgentDisplayNameServiceTest {
    private final UserAgentDisplayNameService service = new UserAgentDisplayNameService();

    @Test
    void condensesChromeWindowsUserAgent() {
        String userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                + "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

        assertEquals("Chrome trên Windows", service.displayName(userAgent));
    }

    @Test
    void doesNotReturnRawInputForUnknownAgent() {
        String userAgent = "some unrecognized raw user agent string";
        assertEquals("Trình duyệt khác trên thiết bị khác", service.displayName(userAgent));
    }
}
