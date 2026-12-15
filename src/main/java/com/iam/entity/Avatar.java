package com.iam.entity; // Package chứa các Entity

import jakarta.persistence.*; // Annotation JPA
import lombok.*; // Lombok

import java.time.LocalDateTime; // Kiểu ngày giờ

@Entity // Đánh dấu Entity
@Table(name = "avatars") // Ánh xạ tới bảng "avatars" lưu lịch sử ảnh đại diện
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Avatar {

    @Id // Khóa chính
    @GeneratedValue(strategy = GenerationType.IDENTITY) // Tự động tăng
    private Long id;

    @Column(name = "user_id", nullable = false) // ID của người dùng sở hữu ảnh này
    private Long userId;

    @Column(name = "file_name", nullable = false, length = 255) // Tên file đã làm sạch lưu trên ổ đĩa
    private String fileName;

    @Column(name = "original_file_name", length = 255) // Tên file gốc khi người dùng tải lên
    private String originalFileName;

    @Column(name = "file_url", nullable = false, length = 500) // Đường dẫn URL truy cập ảnh (VD: /uploads/avatars/...)
    private String fileUrl;

    @Column(name = "file_size_bytes") // Dung lượng file (byte)
    private Long fileSizeBytes;

    @Column(name = "is_current", nullable = false) // Đánh dấu đây có phải ảnh đại diện đang sử dụng hiện tại không
    @Builder.Default
    private boolean current = false;

    @Column(name = "uploaded_at", nullable = false) // Thời điểm tải lên
    private LocalDateTime uploadedAt;

    @Column(name = "deleted", nullable = false) // Cờ xóa mềm
    @Builder.Default
    private boolean deleted = false;
}
