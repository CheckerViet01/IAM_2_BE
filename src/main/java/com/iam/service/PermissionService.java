package com.iam.service; // Khai báo package chứa các lớp nghiệp vụ (Service)

import com.iam.dto.request.PermissionRequest; // DTO nhận dữ liệu tạo/sửa quyền
import com.iam.dto.response.PageResponse; // DTO phân trang chuẩn
import com.iam.dto.response.PermissionResponse; // DTO trả về thông tin quyền
import com.iam.entity.Permission; // Entity ánh xạ bảng permissions
import com.iam.exception.AppException; // Ngoại lệ nghiệp vụ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.PermissionRepository; // Repository truy vấn bảng permissions
import lombok.RequiredArgsConstructor; // Lombok tự tạo constructor inject các biến final
import lombok.extern.slf4j.Slf4j; // Lombok tạo biến log SLF4J
import org.springframework.data.domain.Page; // Kết quả phân trang JPA
import org.springframework.data.domain.Pageable; // Tham số phân trang (page, size, sort)
import org.springframework.stereotype.Service; // Đánh dấu Service Bean
import org.springframework.transaction.annotation.Transactional; // Đảm bảo toàn vẹn giao dịch DB

@Service // Đăng ký Bean Service vào Spring Container
@RequiredArgsConstructor // Tự động inject permissionRepository qua constructor
@Slf4j // Tạo biến log
public class PermissionService {

    private final PermissionRepository permissionRepository; // Repository thao tác bảng permissions

    public PageResponse<PermissionResponse> getPermissions(String keyword, Pageable pageable) { // Lấy danh sách quyền có tìm kiếm & phân trang
        Page<Permission> page = permissionRepository.searchPermissions(keyword, pageable); // Gọi JPQL tìm kiếm trong DB (tự lọc deleted = 0)
        return PageResponse.from(page.map(this::mapToResponse)); // Chuyển từng Permission sang PermissionResponse rồi bọc trong PageResponse
    }

    public PermissionResponse getPermissionById(Long id) { // Lấy chi tiết 1 quyền theo ID
        Permission permission = permissionRepository.findById(id) // Tìm trong bảng permissions theo khóa chính id
                .orElseThrow(() -> new AppException(ErrorCode.PERMISSION_NOT_FOUND)); // Không tìm thấy -> ném lỗi 404 PERMISSION_NOT_FOUND
        return mapToResponse(permission); // Chuyển sang DTO PermissionResponse và trả về
    }

    @Transactional // Bọc trong transaction
    public PermissionResponse createPermission(PermissionRequest request) { // Tạo mới quyền
        String code = request.getEffectiveCode(); // Sinh mã quyền chuẩn dạng RESOURCE:ACTION
        if (permissionRepository.existsByCode(code)) { // Kiểm tra mã quyền đã tồn tại trong DB chưa
            throw new AppException(ErrorCode.PERMISSION_EXISTED); // Trùng mã -> ném lỗi 409 Conflict
        }

        Permission permission = Permission.builder() // Khởi tạo Entity Permission mới
                .code(code) // Gán mã quyền chuẩn (VD: USER:READ)
                .name(request.getName().trim()) // Gán tên hiển thị đã cắt khoảng trắng 2 đầu
                .resource(request.getEffectiveResource()) // Gán tên tài nguyên (VD: USER)
                .action(request.getEffectiveAction()) // Gán tên hành động (VD: READ)
                .description(request.getDescription()) // Gán mô tả chi tiết
                .build(); // Hoàn tất tạo đối tượng Permission

        Permission saved = permissionRepository.save(permission); // Lưu xuống SQL Server (tự động ghi createdBy/createdAt)
        log.info("Created permission: code={}", saved.getCode()); // Ghi log tạo quyền thành công
        return mapToResponse(saved); // Trả về DTO PermissionResponse
    }

    @Transactional // Bọc trong transaction
    public PermissionResponse updatePermission(Long id, PermissionRequest request) { // Cập nhật thông tin quyền
        Permission permission = permissionRepository.findById(id) // Tìm quyền theo id
                .orElseThrow(() -> new AppException(ErrorCode.PERMISSION_NOT_FOUND)); // Không thấy -> 404

        permission.setName(request.getName().trim()); // Cập nhật tên quyền mới
        permission.setResource(request.getEffectiveResource()); // Cập nhật tài nguyên mới
        permission.setAction(request.getEffectiveAction()); // Cập nhật hành động mới
        permission.setDescription(request.getDescription()); // Cập nhật mô tả mới

        Permission updated = permissionRepository.save(permission); // Lưu xuống DB (AuditorAware tự cập nhật updatedBy/updatedAt)
        log.info("Updated permission: id={}, code={}", id, updated.getCode()); // Ghi log cập nhật thành công
        return mapToResponse(updated); // Trả về DTO đã cập nhật
    }

    @Transactional // Bọc trong transaction
    public void deletePermission(Long id) { // Xóa mềm quyền
        Permission permission = permissionRepository.findById(id) // Tìm quyền theo id
                .orElseThrow(() -> new AppException(ErrorCode.PERMISSION_NOT_FOUND)); // Không thấy -> 404
        permissionRepository.delete(permission); // Gọi delete() -> Hibernate chạy UPDATE permissions SET deleted = 1 WHERE id = ?
        log.info("Soft-deleted permission: id={}, code={}", id, permission.getCode()); // Ghi log xóa mềm
    }

    public PermissionResponse mapToResponse(Permission p) { // Chuyển Entity Permission sang DTO PermissionResponse
        return PermissionResponse.builder() // Đóng gói dữ liệu trả về
                .id(p.getId()) // ID quyền
                .code(p.getCode()) // Mã quyền
                .name(p.getName()) // Tên quyền
                .resource(p.getResource()) // Tài nguyên
                .action(p.getAction()) // Hành động
                .description(p.getDescription()) // Mô tả
                .createdAt(p.getCreatedAt()) // Thời điểm tạo
                .createdBy(p.getCreatedBy()) // Người tạo
                .updatedAt(p.getUpdatedAt()) // Thời điểm sửa cuối
                .updatedBy(p.getUpdatedBy()) // Người sửa cuối
                .build(); // Trả về PermissionResponse
    }
}
