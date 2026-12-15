package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.NotBlank; // Kiểm tra không rỗng
import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class PermissionRequest { // DTO dùng cho API tạo mới hoặc cập nhật Quyền

    private String code; // Mã quyền chuẩn RESOURCE:ACTION (tùy chọn, tự sinh nếu trống)

    @NotBlank(message = "Tên quyền không được để trống") // Bắt buộc nhập tên quyền
    private String name; // Tên hiển thị của quyền

    private String module; // Tên module (hỗ trợ Frontend gửi module thay cho resource)

    private String resource; // Tên tài nguyên (VD: USER, ROLE, PERMISSION)

    private String action; // Hành động được phép (VD: READ, CREATE, UPDATE, DELETE)

    private String description; // Mô tả chi tiết quyền

    public String getEffectiveResource() { // Lấy tên tài nguyên chuẩn viết hoa
        if (resource != null && !resource.isBlank()) return resource.trim().toUpperCase(); // Ưu tiên lấy từ field resource
        if (module != null && !module.isBlank()) return module.trim().toUpperCase(); // Nếu không có thì lấy từ module
        if (name != null && name.contains(":")) return name.split(":")[0].trim().toUpperCase(); // Hoặc tách từ chuỗi name dạng "USER:READ"
        return "SYSTEM"; // Mặc định là SYSTEM
    }

    public String getEffectiveAction() { // Lấy tên hành động chuẩn viết hoa
        if (action != null && !action.isBlank()) return action.trim().toUpperCase(); // Ưu tiên lấy từ field action
        if (name != null && name.contains(":")) { // Nếu name có dấu ":" thì lấy phần sau dấu ":"
            String[] parts = name.split(":");
            return parts.length > 1 ? parts[1].trim().toUpperCase() : "ACCESS";
        }
        if (name != null && !name.isBlank()) return name.trim().toUpperCase().replaceAll("[^A-Z0-9_]+", "_"); // Chuyển tên thành định dạng ACTION
        return "ACCESS"; // Mặc định là ACCESS
    }

    public String getEffectiveCode() { // Sinh mã quyền chuẩn dạng RESOURCE:ACTION
        if (code != null && !code.isBlank()) return code.trim().toUpperCase(); // Nếu có truyền code thì viết hoa
        return getEffectiveResource() + ":" + getEffectiveAction(); // Ghép resource và action bằng dấu ":"
    }
}
