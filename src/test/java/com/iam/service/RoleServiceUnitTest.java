package com.iam.service;

import com.iam.dto.request.RoleRequest;
import com.iam.dto.response.RoleResponse;
import com.iam.entity.Role;
import com.iam.exception.AppException;
import com.iam.repository.PermissionRepository;
import com.iam.repository.RoleRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RoleServiceUnitTest {

    @Mock
    private RoleRepository roleRepository;
    @Mock
    private PermissionRepository permissionRepository;
    @Mock
    private PermissionService permissionService;

    @InjectMocks
    private RoleService roleService;

    @Test
    void createRole_Success() {
        RoleRequest req = RoleRequest.builder().code("ROLE_AUDITOR").name("Kiểm toán").build();
        when(roleRepository.existsByCode("ROLE_AUDITOR")).thenReturn(false);
        when(roleRepository.save(any(Role.class))).thenAnswer(inv -> {
            Role r = inv.getArgument(0);
            r.setId(10L);
            return r;
        });

        RoleResponse res = roleService.createRole(req);
        assertEquals("ROLE_AUDITOR", res.getCode());
        verify(roleRepository).save(any(Role.class));
    }

    @Test
    void deleteSystemRole_ThrowsException() {
        Role systemRole = Role.builder().id(1L).code("SYSTEM_ADMIN").system(true).build();
        when(roleRepository.findById(1L)).thenReturn(Optional.of(systemRole));

        assertThrows(AppException.class, () -> roleService.deleteRole(1L));
        verify(roleRepository, never()).delete(any());
    }
}
