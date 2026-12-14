package com.base.demo_auth_module.modules.user.repository;


import com.base.demo_auth_module.modules.user.entity.User;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import jakarta.persistence.LockModeType;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {
    boolean existsByEmailIgnoreCaseAndDeletedAtIsNull(String email);

    @EntityGraph(attributePaths = {"roles", "roles.permissions"})
    @Query("select distinct u from User u where lower(u.email) = lower(:email) and u.deletedAt is null")
    Optional<User> findByEmailWithRolesAndPermissions(@Param("email") String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where lower(u.email) = lower(:email) and u.deletedAt is null")
    Optional<User> findByEmailForUpdate(@Param("email") String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id and u.deletedAt is null")
    Optional<User> findByIdForUpdate(@Param("id") UUID id);

    @EntityGraph(attributePaths = {"roles", "roles.permissions"})
    @Query("select distinct u from User u where u.id = :id and u.deletedAt is null")
    Optional<User> findByIdWithRolesAndPermissions(@Param("id") UUID id);
}
