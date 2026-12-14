package com.base.demo_auth_module.modules.rbac.service.impl;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.config.InitialSuperAdminProperties;
import com.base.demo_auth_module.modules.auth.dto.request.RegisterRequest;
import com.base.demo_auth_module.modules.rbac.service.InitialSuperAdminBootstrapService;
import jakarta.validation.Validator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class InitialSuperAdminBootstrapRunner implements ApplicationRunner {
    private final InitialSuperAdminProperties properties;
    private final InitialSuperAdminBootstrapService bootstrapService;
    private final Validator validator;

    @Override
    public void run(ApplicationArguments args) {
        if (!properties.isEnabled()) return;
        if (properties.getEmail() == null || properties.getPassword() == null
                || properties.getFullName() == null) {
            throw new AppException(ErrorCode.VALIDATION_ERROR,
                    "INITIAL_SUPER_ADMIN_EMAIL, INITIAL_SUPER_ADMIN_PASSWORD, and INITIAL_SUPER_ADMIN_FULL_NAME are required");
        }
        if (!validator.validate(new RegisterRequest(properties.getEmail(), properties.getPassword(),
                properties.getFullName())).isEmpty()) {
            throw new AppException(ErrorCode.VALIDATION_ERROR,
                    "Initial Super Admin settings do not satisfy email, password, or name policy");
        }

        InitialSuperAdminBootstrapService.Outcome outcome = bootstrapService.bootstrap(
                properties.getEmail(), properties.getPassword(), properties.getFullName());
        if (outcome == InitialSuperAdminBootstrapService.Outcome.CREATED) {
            log.warn("Initial Super Admin was provisioned from one-time deployment settings; unset bootstrap variables now");
        } else {
            log.info("Initial Super Admin bootstrap already completed; no account was created");
        }
    }
}
