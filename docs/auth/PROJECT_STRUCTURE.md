# Project package structure

The application is organized by feature first, then by technical responsibility. This keeps each business capability discoverable while preserving the familiar controller, DTO, entity, repository, and service layers.

```text
com.base.demo_auth_module
├── common/                 # Shared response, exceptions, security helpers, utilities
├── config/                 # Application-wide Spring configuration
└── modules/
    ├── auth/
    │   ├── controller/
    │   ├── dto/
    │   │   ├── request/
    │   │   └── response/
    │   ├── entity/
    │   ├── repository/
    │   ├── service/
    │   │   └── impl/
    │   ├── security/
    │   ├── token/
    │   └── notification/
    ├── user/               # User entity and persistence
    ├── session/            # Sessions and refresh tokens
    ├── rbac/               # Roles, permissions, and administration
    └── audit/              # Security audit events
```

For a new feature, create its package under `modules/<feature>/`, then add only the layers it needs. For example, a future room feature could use:

```text
modules/room/
├── controller/
├── dto/request/
├── dto/response/
├── entity/
├── repository/
└── service/
    └── impl/
```

Keep HTTP request and response DTOs separate from persistence entities. Controllers validate requests and delegate to services; repositories handle persistence. Service interfaces live in `service` and implementations in `service/impl` where the module uses that convention. Avoid creating empty packages or placeholder classes before a feature exists.

`common` is for behavior genuinely shared across modules. Feature-specific types should remain in their owning module. In particular, session DTOs belong to `session`, RBAC DTOs to `rbac`, and authentication DTOs to `auth`.
