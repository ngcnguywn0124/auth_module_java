package com.base.demo_auth_module.modules.rbac.entity;



import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Table;

import java.util.UUID;

@Entity
@Table(name = "permissions")
public class Permission {
    @Id
    @GeneratedValue
    private UUID id;
    @Column(nullable = false, unique = true, length = 120)
    private String code;
    @Column(nullable = false, length = 80)
    private String resource;
    @Column(nullable = false, length = 80)
    private String action;

    protected Permission() { }
    public UUID getId() { return id; }
    public String getCode() { return code; }
    public String getResource() { return resource; }
    public String getAction() { return action; }
}
