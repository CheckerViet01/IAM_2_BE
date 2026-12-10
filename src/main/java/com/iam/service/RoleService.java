package com.iam.service; // Khai báo package chứa các lớp nghiệp vụ (Service)

import com.iam.dto.request.AssignPermissionsRequest; // DTO nhận danh sách mã quyền cần gán
import com.iam.dto.request.RoleRequest; // DTO nhận dữ liệu tạo/sửa vai trò
import com.iam.dto.response.PageResponse; // DTO phân trang chuẩn
import com.iam.dto.response.RoleResponse; // DTO trả về thông tin vai trò
import com.iam.entity.Permission; // Entity ánh xạ bảng permissions
import com.iam.entity.Role; // Entity ánh xạ bảng roles
import com.iam.exception.AppException; // Ngoại lệ nghiệp vụ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.PermissionRepository; // Repository truy vấn bảng permissions
import com.iam.repository.RoleRepository; // Repository truy vấn bảng roles
import lombok.RequiredArgsConstructor; // Lombok tự tạo constructor inject các biến final
import lombok.extern.slf4j.Slf4j; // Lombok tạo biến log SLF4J
import org.springframework.data.domain.Page; // Kết quả phân trang JPA
import org.springframework.data.domain.Pageable; // Tham số phân trang (page, size, sort)
import org.springframework.stereotype.Service; // Đánh dấu Service Bean
import org.springframework.transaction.annotation.Transactional; // Đảm bảo toàn vẹn giao dịch DB

import java.util.HashSet; // Tập hợp không trùng lặp
import java.util.List; // Danh sách List
import java.util.Set; // Interface Set
import java.util.stream.Collectors; // Tiện ích Stream

@Service // Đăng ký Bean Service vào Spring Container
@RequiredArgsConstructor // Inject toàn bộ các biến final qua constructor
@Slf4j // Tạo biến log
public class RoleService {

    private final RoleRepository roleRepository; // Repository thao tác bảng roles
    private final PermissionRepository permissionRepository; // Repository thao tác bảng permissions
    private final PermissionService permissionService; // Dùng để chuyển Permission sang PermissionResponse

    public PageResponse<RoleResponse> getRoles(String keyword, Pageable pageable) { // Lấy danh sách vai trò có tìm kiếm & phân trang
        Page<Role> page = roleRepository.searchRoles(keyword, pageable); // Gọi JPQL tìm kiếm trong DB (tự lọc deleted = 0)
        return PageResponse.from(page.map(this::mapToResponse)); // Chuyển từng Role sang RoleResponse rồi bọc trong PageResponse
    }

    public RoleResponse getRoleById(Long id) { // Lấy chi tiết 1 vai trò theo ID
        Role role = roleRepository.findById(id) // Tìm trong bảng roles theo khóa chính id
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND)); // Không thấy -> ném lỗi 404 ROLE_NOT_FOUND
        return mapToResponse(role); // Chuyển sang DTO RoleResponse và trả về
    }

    @Transactional // Bọc trong transaction
    public RoleResponse createRole(RoleRequest request) { // Tạo mới vai trò
        String code = request.getEffectiveCode(); // Chuẩn hóa mã vai trò (tự thêm tiền tố ROLE_ nếu chưa có)
        if (roleRepository.existsByCode(code)) { // Kiểm tra mã vai trò đã tồn tại chưa
            throw new AppException(ErrorCode.ROLE_EXISTED); // Trùng -> ném lỗi 409 Conflict
        }

        Role role = Role.builder() // Khởi tạo Entity Role mới
                .code(code) // Gán mã vai trò
                .name(request.getName().trim()) // Gán tên hiển thị đã cắt khoảng trắng
                .description(request.getDescription()) // Gán mô tả chi tiết
                .system(false) // Đánh dấu không phải vai trò hệ thống (cho phép sửa/xóa sau này)
                .build(); // Hoàn tất tạo đối tượng Role

        Role saved = roleRepository.save(role); // Lưu xuống SQL Server (tự ghi createdBy/createdAt)
        log.info("Created role: code={}", saved.getCode()); // Ghi log tạo vai trò
        return mapToResponse(saved); // Trả về DTO RoleResponse
    }

    @Transactional // Bọc trong transaction
    public RoleResponse updateRole(Long id, RoleRequest request) { // Cập nhật tên và mô tả vai trò
        Role role = roleRepository.findById(id) // Tìm vai trò theo id
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND)); // Không thấy -> 404

        role.setName(request.getName().trim()); // Cập nhật tên vai trò mới
        role.setDescription(request.getDescription()); // Cập nhật mô tả mới

        Role updated = roleRepository.save(role); // Lưu xuống DB (AuditorAware tự ghi updatedBy/updatedAt)
        log.info("Updated role: id={}, code={}", id, updated.getCode()); // Ghi log
        return mapToResponse(updated); // Trả về DTO đã cập nhật
    }

    @Transactional // Bọc trong transaction
    public void deleteRole(Long id) { // Xóa mềm vai trò
        Role role = roleRepository.findById(id) // Tìm vai trò theo id
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND)); // Không thấy -> 404

        if (role.isSystem()) { // Nếu là vai trò mặc định hệ thống (SYSTEM_ADMIN, USER_MANAGER, USER)
            throw new AppException(ErrorCode.CANNOT_DELETE_SYSTEM_ROLE); // Cấm xóa -> ném lỗi 400 Bad Request
        }

        roleRepository.delete(role); // Gọi delete() -> Hibernate chạy UPDATE roles SET deleted = 1 WHERE id = ? (Xóa mềm)
        log.info("Soft-deleted role: id={}, code={}", id, role.getCode()); // Ghi log
    }

    @Transactional // Bọc trong transaction
    public RoleResponse assignPermissions(Long roleId, AssignPermissionsRequest request) { // Gán danh sách quyền cho vai trò
        Role role = roleRepository.findById(roleId) // Tìm vai trò theo roleId
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND)); // Không thấy -> 404

        List<Permission> permissions = permissionRepository.findByCodeIn(request.getPermissionCodes()); // Lấy các Entity Permission theo danh sách mã code
        role.setPermissions(new HashSet<>(permissions)); // Gán đè tập quyền mới cho vai trò (cập nhật bảng role_permissions)

        Role saved = roleRepository.save(role); // Lưu xuống SQL Server
        log.info("Assigned {} permissions to role: {}", permissions.size(), saved.getCode()); // Ghi log số lượng quyền đã gán
        return mapToResponse(saved); // Trả về DTO RoleResponse kèm danh sách quyền mới
    }

    public RoleResponse mapToResponse(Role role) { // Chuyển Entity Role sang DTO RoleResponse
        Set<com.iam.dto.response.PermissionResponse> permissionResponses = role.getPermissions() != null // Nếu vai trò có danh sách quyền
                ? role.getPermissions().stream().map(permissionService::mapToResponse).collect(Collectors.toSet()) // Map từng Permission sang PermissionResponse
                : Set.of(); // Nếu null thì trả tập rỗng

        return RoleResponse.builder() // Đóng gói dữ liệu trả về
                .id(role.getId()) // ID vai trò
                .code(role.getCode()) // Mã vai trò
                .name(role.getName()) // Tên vai trò
                .description(role.getDescription()) // Mô tả
                .system(role.isSystem()) // Cờ vai trò hệ thống
                .permissions(permissionResponses) // Danh sách quyền thuộc vai trò
                .createdAt(role.getCreatedAt()) // Thời điểm tạo
                .createdBy(role.getCreatedBy()) // Người tạo
                .updatedAt(role.getUpdatedAt()) // Thời điểm sửa cuối
                .updatedBy(role.getUpdatedBy()) // Người sửa cuối
                .build(); // Trả về RoleResponse
    }
}
