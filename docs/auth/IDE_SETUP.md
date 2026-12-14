# IDE setup

## IntelliJ IDEA

1. Open the folder containing `pom.xml` and import it as a Maven project.
2. Select JDK 21 for the project SDK and Maven runner.
3. Create a local PostgreSQL database, then copy `.env.example` values into a Run Configuration's environment. Activate the `local` Spring profile to enable local Swagger UI. Generate an RSA key pair as shown in `README.md` and inject the PEM contents.
4. Generate independent `RATE_LIMIT_HMAC_KEY` and `VERIFICATION_HMAC_KEY` values with `openssl rand -hex 32`. Start Mailpit and set `MAIL_ENABLED=true`, `MAIL_HOST=localhost`, and `MAIL_PORT=1025` for registration/reset code testing. Set `AUTH_COOKIE_SECURE=false` only for local HTTP.
5. Run `DemoAuthModuleApplication`. Flyway applies pending migrations at startup.
6. Open `http://localhost:8080/swagger-ui.html`; health status is `http://localhost:8080/actuator/health`.
7. Run focused tests with `mvnw.cmd "-Dtest=InitialSuperAdminBootstrapServiceImplTest,StrongPasswordValidatorTest,VerificationCodeServiceTest,UserAgentDisplayNameServiceTest,UserVerificationTest,GlobalExceptionHandlerTest,TraceIdFilterTest,RefreshWorkflowTest,JwtServiceTest,JwtPropertiesValidationTest,PasswordEncoderTest,LoginAttemptPolicyTest" test`; run the full suite with `mvnw.cmd test` after configuring PostgreSQL.

## VS Code

1. Install Extension Pack for Java and open the project root.
2. Ensure the Java extension uses JDK 21. Maven Wrapper is included; set `SPRING_PROFILES_ACTIVE=local` in the launch environment for local Swagger UI. No custom `launch.json` is required for `mvnw.cmd spring-boot:run`.
3. Configure environment variables in the integrated terminal or a Java launch configuration. Do not store private keys in workspace settings or commit them.
4. Run the application with `mvnw.cmd spring-boot:run`, tests with `mvnw.cmd test`, and use the Java debugger's normal attach/run controls if debugging a launch configuration.

## Codex / Antigravity

Reopen `C:\base_module\demo_auth_module` as the workspace and include the repository's `AGENTS.md` instructions. Before auth changes, inspect `pom.xml`, `application.properties`, all `db/migration` files, the relevant `security`/`config` packages, and `docs/auth`. Keep migrations forward-only and align API examples with actual controller routes. Useful commands are `mvnw.cmd -DskipTests compile`, the focused test command above, and `mvnw.cmd test` with a reachable PostgreSQL database. Do not place production secrets or signing keys in prompts or source files.
