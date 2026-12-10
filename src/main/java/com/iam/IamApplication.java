package com.iam; // Khai báo package gốc của ứng dụng

import org.springframework.boot.SpringApplication; // Lớp khởi chạy ứng dụng Spring Boot
import org.springframework.boot.autoconfigure.SpringBootApplication; // Annotation tổng hợp @Configuration, @EnableAutoConfiguration, @ComponentScan

@SpringBootApplication // Đánh dấu đây là lớp chính để Spring Boot tự động cấu hình và quét các Bean trong package com.iam
public class IamApplication {
    public static void main(String[] args) { // Điểm khởi đầu (entry point) của chương trình Java
        SpringApplication.run(IamApplication.class, args); // Khởi động Spring Container, nhúng Tomcat Server và chạy ứng dụng
    }
}
