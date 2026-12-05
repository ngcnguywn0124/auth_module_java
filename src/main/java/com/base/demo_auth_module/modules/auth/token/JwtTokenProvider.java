package com.base.demo_auth_module.modules.auth.token;



import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
@RequiredArgsConstructor
public class JwtTokenProvider {
    private final JwtService jwtService;

    public boolean isValid(String token) { return jwtService.isValid(token); }
    public UUID getSubject(String token) { return jwtService.getSubject(token); }
    public UUID getSessionId(String token) { return jwtService.getSessionId(token); }
}
