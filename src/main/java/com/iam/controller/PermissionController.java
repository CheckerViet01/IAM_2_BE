package com.iam.controller; // Khai báo package chứa các REST Controller

import com.iam.dto.request.PermissionRequest; // DTO nhận dữ liệu tạo/sửa quyền
import com.iam.dto.response.ApiResponse; // Lớp bọc JSON chuẩn trả về cho Client
import com.iam.dto.response.PageResponse; // Lớp bọc kết quả phân trang chuẩn
import com.iam.dto.response.PermissionResponse; // DTO trả về thông tin quyền
import com.iam.service.PermissionService; // Service xử lý logic nghiệp vụ của Permission
import io.swagger.v3.oas.annotations.Operation; // Annotation mô tả API trên Swagger
import io.swagger.v3.oas.annotations.tags.Tag; // Annotation gom nhóm API trên Swagger
import jakarta.validation.Valid; // Kích hoạt kiểm tra ràng buộc dữ liệu (@NotBlank...) trên DTO
import lombok.RequiredArgsConstructor; // Lombok tự tạo constructor inject các biến final
import org.springframework.data.domain.Pageable; // Đối tượng chứa thông tin phân trang (page, size, sort)
import org.springframework.data.web.PageableDefault; // Đặt giá trị mặc định cho Pageable
import org.springframework.security.access.prepost.PreAuthorize; // Annotation kiểm tra quyền trước khi vào hàm
import org.springframework.web.bind.annotation.*; // Các annotation định nghĩa REST API (@GetMapping, @PostMapping...)

@RestController // Đánh dấu đây là REST Controller, tự động chuyển kết quả trả về thành JSON
@RequestMapping({"/api/permissions", "/api/v1/permissions"}) // Ánh xạ đường dẫn gốc cho API Quyền
@RequiredArgsConstructor // Tự động inject permissionService qua constructor
@Tag(name = "Phân quyền - Quyền (Permissions)", description = "Các API CRUD quản lý quyền trong hệ thống RBAC") // Tiêu đề nhóm trên Swagger UI
public class PermissionController {

    private final PermissionService permissionService; // Khai báo Service xử lý nghiệp vụ quyền

    @GetMapping // Đón HTTP GET /api/v1/permissions
    @PreAuthorize("hasPermission('PERMISSION', 'READ')") // Gọi CustomPermissionEvaluator kiểm tra quyền PERMISSION:READ
    @Operation(summary = "Xem danh sách quyền (hỗ trợ tìm kiếm và phân trang)") // Mô tả trên Swagger
    public ApiResponse<PageResponse<PermissionResponse>> getPermissions(
            @RequestParam(required = false) String keyword, // Nhận từ khóa tìm kiếm từ query param (không bắt buộc)
            @PageableDefault(size = 10) Pageable pageable) { // Nhận tham số phân trang (mặc định 10 dòng/trang)
        return ApiResponse.ok(permissionService.getPermissions(keyword, pageable)); // Gọi Service lấy danh sách phân trang và bọc trong ApiResponse
    }

    @GetMapping("/{id}") // Đón HTTP GET /api/v1/permissions/{id}
    @PreAuthorize("hasPermission('PERMISSION', 'READ')") // Kiểm tra quyền PERMISSION:READ
    @Operation(summary = "Xem chi tiết quyền theo ID") // Mô tả trên Swagger
    public ApiResponse<PermissionResponse> getPermissionById(@PathVariable Long id) { // Lấy id từ đường dẫn URL
        return ApiResponse.ok(permissionService.getPermissionById(id)); // Gọi Service tìm quyền theo id và trả về
    }

    @PostMapping // Đón HTTP POST /api/v1/permissions
    @PreAuthorize("hasPermission('PERMISSION', 'CREATE')") // Kiểm tra quyền PERMISSION:CREATE
    @Operation(summary = "Tạo mới quyền") // Mô tả trên Swagger
    public ApiResponse<PermissionResponse> createPermission(@Valid @RequestBody PermissionRequest request) { // Validate và đọc JSON body vào PermissionRequest
        return ApiResponse.ok("Tạo quyền thành công", permissionService.createPermission(request)); // Gọi Service tạo quyền mới và trả về kết quả
    }

    @PutMapping("/{id}") // Đón HTTP PUT /api/v1/permissions/{id}
    @PreAuthorize("hasPermission('PERMISSION', 'UPDATE')") // Kiểm tra quyền PERMISSION:UPDATE
    @Operation(summary = "Cập nhật thông tin quyền") // Mô tả trên Swagger
    public ApiResponse<PermissionResponse> updatePermission(
            @PathVariable Long id, // Lấy id quyền cần sửa từ URL
            @Valid @RequestBody PermissionRequest request) { // Validate và đọc dữ liệu mới từ JSON body
        return ApiResponse.ok("Cập nhật quyền thành công", permissionService.updatePermission(id, request)); // Gọi Service cập nhật quyền và trả về
    }

    @DeleteMapping("/{id}") // Đón HTTP DELETE /api/v1/permissions/{id}
    @PreAuthorize("hasPermission('PERMISSION', 'DELETE')") // Kiểm tra quyền PERMISSION:DELETE
    @Operation(summary = "Xóa mềm quyền") // Mô tả trên Swagger
    public ApiResponse<Void> deletePermission(@PathVariable Long id) { // Lấy id quyền cần xóa mềm
        permissionService.deletePermission(id); // Gọi Service thực hiện xóa mềm (UPDATE deleted = 1)
        return ApiResponse.ok("Xóa mềm quyền thành công", null); // Trả về thông báo thành công
    }
}
