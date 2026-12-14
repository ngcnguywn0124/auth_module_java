package com.base.demo_auth_module.modules.rbac.service;

public interface InitialSuperAdminBootstrapService {
    Outcome bootstrap(String email, String password, String fullName);

    enum Outcome {
        CREATED,
        ALREADY_BOOTSTRAPPED
    }
}
