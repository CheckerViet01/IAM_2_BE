package com.iam.controller; // Khai báo package chứa các REST Controller

import com.iam.dto.request.AssignPermissionsRequest; // DTO nhận danh sách mã quyền cần gán cho vai trò
import com.iam.dto.request.RoleRequest; // DTO nhận dữ liệu tạo/sửa vai trò
import com.iam.dto.response.ApiResponse; // Lớp bọc JSON chuẩn
import com.iam.dto.response.PageResponse; // Lớp bọc kết quả phân trang
import com.iam.dto.response.RoleResponse; // DTO trả về thông tin vai trò
import com.iam.entity.Permission; // Entity Permission
import com.iam.repository.PermissionRepository; // Repository truy vấn bảng permissions
import com.iam.service.RoleService; // Service xử lý nghiệp vụ vai trò
import io.swagger.v3.oas.annotations.Operation; // Mô tả Swagger
import io.swagger.v3.oas.annotations.tags.Tag; // Nhóm Swagger
import jakarta.validation.Valid; // Kích hoạt validation trên DTO
import lombok.RequiredArgsConstructor; // Tự động inject biến final
import org.springframework.data.domain.Pageable; // Tham số phân trang
import org.springframework.data.web.PageableDefault; // Giá trị phân trang mặc định
import org.springframework.security.access.prepost.PreAuthorize; // Kiểm tra quyền RBAC
import org.springframework.web.bind.annotation.*; // Các annotation REST

import java.util.HashSet; // Tập hợp không trùng lặp
import java.util.List; // Danh sách List
import java.util.Set; // Interface Set
import java.util.stream.Collectors; // Tiện ích chuyển đổi Stream

@RestController // Đánh dấu REST Controller
@RequestMapping({"/api/roles", "/api/v1/roles"}) // Ánh xạ đường dẫn gốc cho API Vai trò
@RequiredArgsConstructor // Inject roleService và permissionRepository
@Tag(name = "Phân quyền - Vai trò (Roles)", description = "Các API CRUD quản lý vai trò và gán quyền trong RBAC") // Nhóm Swagger
public class RoleController {

    private final RoleService roleService; // Service xử lý logic vai trò
    private final PermissionRepository permissionRepository; // Dùng tra cứu mã code quyền khi Frontend gửi lên danh sách ID

    @GetMapping // Đón HTTP GET /api/v1/roles
    @PreAuthorize("hasPermission('ROLE', 'READ')") // Kiểm tra quyền ROLE:READ
    @Operation(summary = "Xem danh sách vai trò (hỗ trợ tìm kiếm và phân trang)")
    public ApiResponse<PageResponse<RoleResponse>> getRoles(
            @RequestParam(required = false) String keyword, // Từ khóa tìm kiếm (tùy chọn)
            @PageableDefault(size = 10) Pageable pageable) { // Phân trang mặc định 10 dòng/trang
        return ApiResponse.ok(roleService.getRoles(keyword, pageable)); // Gọi Service lấy danh sách phân trang
    }

    @GetMapping("/{id}") // Đón HTTP GET /api/v1/roles/{id}
    @PreAuthorize("hasPermission('ROLE', 'READ')") // Kiểm tra quyền ROLE:READ
    @Operation(summary = "Xem chi tiết vai trò theo ID")
    public ApiResponse<RoleResponse> getRoleById(@PathVariable Long id) { // Lấy id từ URL
        return ApiResponse.ok(roleService.getRoleById(id)); // Gọi Service lấy chi tiết vai trò
    }

    @PostMapping // Đón HTTP POST /api/v1/roles
    @PreAuthorize("hasPermission('ROLE', 'CREATE')") // Kiểm tra quyền ROLE:CREATE
    @Operation(summary = "Tạo mới vai trò")
    public ApiResponse<RoleResponse> createRole(@Valid @RequestBody RoleRequest request) { // Validate và đọc JSON body
        return ApiResponse.ok("Tạo vai trò thành công", roleService.createRole(request)); // Gọi Service tạo vai trò mới
    }

    @PutMapping("/{id}") // Đón HTTP PUT /api/v1/roles/{id}
    @PreAuthorize("hasPermission('ROLE', 'UPDATE')") // Kiểm tra quyền ROLE:UPDATE
    @Operation(summary = "Cập nhật vai trò")
    public ApiResponse<RoleResponse> updateRole(
            @PathVariable Long id, // Lấy id vai trò cần sửa
            @Valid @RequestBody RoleRequest request) { // Validate dữ liệu cập nhật
        return ApiResponse.ok("Cập nhật vai trò thành công", roleService.updateRole(id, request)); // Gọi Service cập nhật vai trò
    }

    @DeleteMapping("/{id}") // Đón HTTP DELETE /api/v1/roles/{id}
    @PreAuthorize("hasPermission('ROLE', 'DELETE')") // Kiểm tra quyền ROLE:DELETE
    @Operation(summary = "Xóa mềm vai trò")
    public ApiResponse<Void> deleteRole(@PathVariable Long id) { // Lấy id vai trò cần xóa
        roleService.deleteRole(id); // Gọi Service xóa mềm (chặn nếu là vai trò hệ thống)
        return ApiResponse.ok("Xóa mềm vai trò thành công", null); // Trả về thông báo thành công
    }

    @PostMapping("/{id}/permissions") // Đón HTTP POST /api/v1/roles/{id}/permissions
    @PreAuthorize("hasPermission('ROLE', 'ASSIGN_PERMISSION')") // Kiểm tra quyền ROLE:ASSIGN_PERMISSION
    @Operation(summary = "Gán quyền cho vai trò")
    public ApiResponse<RoleResponse> assignPermissions(
            @PathVariable Long id, // Lấy id vai trò
            @Valid @RequestBody AssignPermissionsRequest request) { // Nhận danh sách permissionCodes
        return ApiResponse.ok("Gán quyền cho vai trò thành công", roleService.assignPermissions(id, request)); // Gọi Service gán quyền
    }

    @PutMapping("/{id}/permissions") // Đón HTTP PUT /api/v1/roles/{id}/permissions (hỗ trợ Frontend gửi mảng ID quyền)
    @PreAuthorize("hasPermission('ROLE', 'ASSIGN_PERMISSION')") // Kiểm tra quyền ROLE:ASSIGN_PERMISSION
    @Operation(summary = "Gán quyền cho vai trò (Hỗ trợ danh sách ID quyền từ Frontend)")
    public ApiResponse<RoleResponse> assignPermissionsPut(
            @PathVariable Long id, // Lấy id vai trò
            @RequestBody List<Long> permissionIds) { // Nhận danh sách ID các quyền từ Frontend
        List<Permission> perms = permissionRepository.findAllById(permissionIds != null ? permissionIds : List.of()); // Truy vấn các Entity Permission theo ID
        Set<String> codes = perms.stream().map(Permission::getCode).collect(Collectors.toSet()); // Trích xuất tập mã code của các quyền đó
        AssignPermissionsRequest req = AssignPermissionsRequest.builder().permissionCodes(codes).build(); // Đóng gói thành AssignPermissionsRequest
        return ApiResponse.ok("Gán quyền cho vai trò thành công", roleService.assignPermissions(id, req)); // Gọi Service gán quyền cho vai trò
    }
}
