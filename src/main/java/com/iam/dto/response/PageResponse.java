package com.iam.dto.response; // Package chứa các DTO Response

import lombok.*; // Lombok
import org.springframework.data.domain.Page; // Đối tượng Page của Spring Data JPA

import java.util.List; // Danh sách List

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class PageResponse<T> { // DTO phân trang chuẩn hóa trả về cho Frontend (User, Role, Permission)

    private List<T> content; // Danh sách dữ liệu của trang hiện tại
    private int pageNumber; // Số thứ tự trang hiện tại (bắt đầu từ 0)
    private int pageSize; // Số lượng bản ghi tối đa trên 1 trang
    private long totalElements; // Tổng số bản ghi tìm thấy trong Database
    private int totalPages; // Tổng số trang
    private boolean first; // Cờ báo đây có phải trang đầu tiên không
    private boolean last; // Cờ báo đây có phải trang cuối cùng không

    public static <T> PageResponse<T> from(Page<T> page) { // Hàm chuyển đổi từ Page<T> của Spring JPA sang PageResponse<T>
        return PageResponse.<T>builder()
                .content(page.getContent()) // Lấy danh sách phần tử
                .pageNumber(page.getNumber()) // Lấy số trang hiện tại
                .pageSize(page.getSize()) // Lấy kích thước trang
                .totalElements(page.getTotalElements()) // Lấy tổng số phần tử
                .totalPages(page.getTotalPages()) // Lấy tổng số trang
                .first(page.isFirst()) // Có phải trang đầu không
                .last(page.isLast()) // Có phải trang cuối không
                .build(); // Trả về PageResponse
    }
}
