package com.iam.entity; // Package chứa các Entity ánh xạ bảng Database

import jakarta.persistence.Column; // Ánh xạ cột trong bảng
import jakarta.persistence.EntityListeners; // Gắn bộ lắng nghe sự kiện JPA
import jakarta.persistence.MappedSuperclass; // Đánh dấu lớp cha để các Entity con kế thừa cột (không tạo bảng riêng)
import lombok.Getter; // Tự động sinh getter
import lombok.Setter; // Tự động sinh setter
import org.springframework.data.annotation.CreatedBy; // Tự động điền người tạo
import org.springframework.data.annotation.CreatedDate; // Tự động điền thời gian tạo
import org.springframework.data.annotation.LastModifiedBy; // Tự động điền người sửa cuối
import org.springframework.data.annotation.LastModifiedDate; // Tự động điền thời gian sửa cuối
import org.springframework.data.jpa.domain.support.AuditingEntityListener; // Listener thực thi JPA Auditing

import java.time.LocalDateTime; // Kiểu ngày giờ

@MappedSuperclass // Các bảng con (users, roles, permissions...) sẽ thừa hưởng toàn bộ 5 cột dưới đây
@EntityListeners(AuditingEntityListener.class) // Kích hoạt SecurityAuditorAware tự động điền createdBy/updatedBy khi save()
@Getter
@Setter
public abstract class BaseEntity {

    @Column(name = "deleted", nullable = false) // Cột đánh dấu xóa mềm (0 = chưa xóa, 1 = đã xóa)
    private boolean deleted = false;

    @CreatedDate // Tự động gán thời gian hiện tại khi INSERT lần đầu
    @Column(name = "created_at", nullable = false, updatable = false) // Không cho phép sửa cột này khi UPDATE
    private LocalDateTime createdAt;

    @CreatedBy // Tự động lấy username từ SecurityAuditorAware khi INSERT
    @Column(name = "created_by", length = 100)
    private String createdBy;

    @LastModifiedDate // Tự động cập nhật thời gian hiện tại mỗi khi UPDATE
    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @LastModifiedBy // Tự động cập nhật username từ SecurityAuditorAware mỗi khi UPDATE
    @Column(name = "updated_by", length = 100)
    private String updatedBy;
}
