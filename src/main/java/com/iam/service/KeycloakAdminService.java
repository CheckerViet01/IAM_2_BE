package com.iam.service; // Khai báo package chứa các lớp Service

import com.iam.dto.response.TokenResponse; // DTO chứa accessToken và refreshToken
import com.iam.exception.AppException; // Ngoại lệ nghiệp vụ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import jakarta.ws.rs.core.Response; // Đối tượng Response của thư viện JAX-RS (Keycloak Admin Client)
import lombok.extern.slf4j.Slf4j; // Lombok tạo biến log
import org.keycloak.OAuth2Constants; // Chứa hằng số OAuth2 (CLIENT_CREDENTIALS)
import org.keycloak.admin.client.Keycloak; // Client kết nối Keycloak Admin REST API
import org.keycloak.admin.client.KeycloakBuilder; // Builder khởi tạo Keycloak Client
import org.keycloak.admin.client.resource.RealmResource; // Tài nguyên đại diện cho 1 Realm trên Keycloak
import org.keycloak.admin.client.resource.UsersResource; // Tài nguyên quản lý danh sách Users trên Keycloak
import org.keycloak.representations.idm.CredentialRepresentation; // Đại diện thông tin mật khẩu của User trên Keycloak
import org.keycloak.representations.idm.UserRepresentation; // Đại diện thông tin User trên Keycloak
import org.springframework.beans.factory.annotation.Value; // Đọc cấu hình từ application.yml
import org.springframework.http.*; // Các lớp HTTP (HttpHeaders, MediaType, HttpEntity, ResponseEntity)
import org.springframework.stereotype.Service; // Đánh dấu Service Bean
import org.springframework.util.LinkedMultiValueMap; // Map hỗ trợ gửi form-urlencoded
import org.springframework.util.MultiValueMap; // Interface MultiValueMap
import org.springframework.web.client.RestTemplate; // Công cụ gọi HTTP REST API tới Keycloak

import java.util.Collections; // Tiện ích Collection
import java.util.List; // Danh sách List
import java.util.Map; // Interface Map

@Service // Đăng ký Bean Service
@Slf4j // Tạo biến log
public class KeycloakAdminService {

    @Value("${app.keycloak.auth-server-url:http://localhost:8180}") // URL máy chủ Keycloak
    private String authServerUrl;

    @Value("${app.keycloak.realm:iam-realm}") // Tên Realm trên Keycloak
    private String realm;

    @Value("${app.keycloak.client-id:iam-frontend}") // Client ID dành cho người dùng đăng nhập
    private String clientId;

    @Value("${app.keycloak.admin-client-id:iam-admin-client}") // Client ID quản trị có quyền tạo/sửa/xóa user
    private String adminClientId;

    @Value("${app.keycloak.admin-client-secret:}") // Secret key của Admin Client
    private String adminClientSecret;

    @Value("${app.keycloak.login-page-url:}") // Đường dẫn trang đăng nhập mặc định của Keycloak
    private String loginPageUrl;

    private final RestTemplate restTemplate = new RestTemplate(); // Khởi tạo RestTemplate gọi các endpoint OIDC của Keycloak

    private Keycloak getKeycloakClient() { // Tạo kết nối Admin tới Keycloak bằng Client Credentials
        return KeycloakBuilder.builder() // khởi tạo công cụ lắp ráp kết nối tới Keycloak.
                .serverUrl(authServerUrl) // Trỏ tới http://localhost:8180
                .realm(realm) // Chọn realm iam-realm
                .clientId(adminClientId) // Dùng client iam-admin-client
                .clientSecret(adminClientSecret) // Truyền secret để xác thực quyền admin
                .grantType(OAuth2Constants.CLIENT_CREDENTIALS) //Chọn cơ chế xác thực Server-to-Server
                //(máy chủ gọi máy chủ, dùng clientId + clientSecret chứ không cần tài khoản/mật khẩu của người dùng cụ thể nào)
                .build(); // Trả về instance Keycloak
    }

    private UsersResource getUsersResource() { //truy cập vào danh sách user trên keyclock
        Keycloak keycloak = getKeycloakClient(); //Gọi hàm số 1 ở trên để lấy kết nối đang có quyền admin.
        RealmResource realmResource = keycloak.realm(realm); //Trỏ vào đúng realm của dự án. --Iam-realm
        return realmResource.users(); // Trả về tài nguyên users để thao tác CRUD
    }

    /**
     * @param username
     * @param email
     * @param password
     * @param fullName
     * @return
     */
    public String createUser(String username, String email, String password, String fullName) { // Tạo tài khoản mới trên Keycloak và trả về UUID
        try {
            UsersResource usersResource = getUsersResource(); // Lấy tài nguyên Users từ Keycloak
            //UsersResource (thuộc package org.keycloak.admin.client.resource) ,
            //là một giao diện gọi REST API từ xa sang server Keycloak.
            //Khi bạn gọi bất kỳ hàm nào từ usersResource, thư viện keycloak-admin-client sẽ tự động dùng iam-admin-client và admin-client-secret để xin một Admin Access Token
            //từ Keycloak (theo luồng Client Credentials), đính kèm vào Header và thực thi lệnh quản trị.

            //gọi sang Keycloak Admin API để kiểm tra xem một tài khoản 
            // ///có tên đăng nhập khớp chính xác với username đã tồn tại trên Keycloak hay chưa.
            List<UserRepresentation> existingByUsername = usersResource.searchByUsername(username, true); // Tìm chính xác username trên Keycloak
            if (!existingByUsername.isEmpty()) { // Nếu username đã tồn tại trên Keycloak
                throw new AppException(ErrorCode.USER_EXISTED, "Tên đăng nhập đã tồn tại trên Keycloak: " + username); // Báo lỗi 409
            }
            List<UserRepresentation> existingByEmail = usersResource.searchByEmail(email, true); // Tìm chính xác email trên Keycloak
            if (!existingByEmail.isEmpty()) { // Nếu email đã tồn tại trên Keycloak
                throw new AppException(ErrorCode.USER_EXISTED, "Email đã tồn tại trên Keycloak: " + email); // Báo lỗi 409
            }

            UserRepresentation user = new UserRepresentation(); // Tạo đối tượng User của Keycloak
            user.setUsername(username); // Gán username
            user.setEmail(email); // Gán email
            user.setEnabled(true); // Kích hoạt tài khoản ngay
            user.setEmailVerified(true); // Đánh dấu email đã xác thực để đăng nhập được luôn
            if (fullName != null && !fullName.isBlank()) { // Nếu có họ tên đầy đủ
                String[] parts = fullName.trim().split(" ", 2); // Tách thành FirstName và LastName
                user.setFirstName(parts[0]); // Gán FirstName
                if (parts.length > 1) { // Nếu có phần tên sau dấu cách
                    user.setLastName(parts[1]); // Gán LastName
                }
            }

            if (password != null && !password.isBlank()) { // Nếu có truyền mật khẩu
                //, Keycloak Admin API không nhận trực tiếp một chuỗi String thô 
                // mà bắt buộc phải gói thông tin đó vào đối tượng CredentialRepresentation (để serialize thành JSON gửi qua REST API).
                CredentialRepresentation credential = new CredentialRepresentation(); // Tạo đối tượng thông tin xác thực
                credential.setType(CredentialRepresentation.PASSWORD); // Loại xác thực là mật khẩu
                credential.setValue(password); // Keycloak sẽ tự động băm/hash mật khẩu này theo cấu hình của Realm khi nhận được
                credential.setTemporary(false); // false = mật khẩu vĩnh viễn, không bắt đổi khi đăng nhập lần đầu
                user.setCredentials(Collections.singletonList(credential)); // Gắn mật khẩu vào UserRepresentation
            }
 
            //Gửi API tạo user sang Keycloak và hứng kết quả phản hồi HTTP (Response).
            Response response = usersResource.create(user); 
            int status = response.getStatus(); // Lấy mã HTTP status trả về từ Keycloak

            if (status == 201) { // Nếu tạo thành công (HTTP 201 Created)
                //Khi tạo thành công, Keycloak không trả về ID trong body JSON mà gắn đường dẫn của user mới vào header Location
                // Lấy URL vừa tạo từ Header Location , ví dụ : /admin/realms/iam-realm/users/550e8400-e29b-41d4-a716-446655440000
                String path = response.getLocation().getPath();

                String userId = path.replaceAll(".*/([^/]+)$", "$1"); // Cắt lấy phần UUID ở cuối URL làm keycloakId
                log.info("Successfully created Keycloak user: username={}, keycloakId={}", username, userId); // Ghi log thành công

                if (password != null && !password.isBlank()) { // Gọi thêm resetPassword để đảm bảo mật khẩu hoạt động 100% trên Keycloak
                    try {
                        CredentialRepresentation credential = new CredentialRepresentation(); // Tạo lại credential
                        credential.setType(CredentialRepresentation.PASSWORD); // Loại password
                        credential.setValue(password); // Giá trị mật khẩu
                        credential.setTemporary(false); // Mật khẩu vĩnh viễn
                        usersResource.get(userId).resetPassword(credential); // Đặt lại mật khẩu cho user vừa tạo
                        log.info("Activated permanent password on Keycloak for userId={}", userId); // Ghi log
                    } catch (Exception credEx) { // Bắt lỗi phụ nếu có
                        log.warn("Failed to reset password right after creation: {}", credEx.getMessage()); // Ghi log cảnh báo
                    }
                }

                return userId; // Trả về UUID của user trên Keycloak
            } else if (status == 409) { // Nếu bị trùng trên Keycloak (HTTP 409)
                throw new AppException(ErrorCode.USER_EXISTED, "User đã tồn tại trên Keycloak"); // Ném lỗi 409
            } else { // Các mã lỗi khác từ Keycloak
                log.error("Failed to create Keycloak user, status={}", status); // Ghi log lỗi
                throw new AppException(ErrorCode.KEYCLOAK_ERROR, "Không thể tạo tài khoản trên Keycloak. Mã lỗi: " + status); // Ném lỗi 502
            }
        } catch (AppException ae) { // Nếu là AppException thì ném thẳng ra ngoài
            throw ae;
        } catch (Exception ex) { // Nếu lỗi kết nối mạng/Keycloak
            log.error("Error creating Keycloak user: ", ex); // Ghi log lỗi
            throw new AppException(ErrorCode.KEYCLOAK_ERROR, "Lỗi kết nối Keycloak: " + ex.getMessage()); // Ném lỗi KEYCLOAK_ERROR
        }
    }

    public void lockUser(String keycloakId, boolean locked) { // Khóa hoặc mở khóa tài khoản trên Keycloak
        if (keycloakId == null || keycloakId.isBlank()) return; // Bỏ qua nếu user không có keycloakId
        try {
            UsersResource usersResource = getUsersResource(); // Lấy UsersResource
            UserRepresentation user = usersResource.get(keycloakId).toRepresentation(); // Lấy thông tin user theo keycloakId trên Keycloak
            user.setEnabled(!locked); // Nếu locked=true thì setEnabled(false) để khóa trên Keycloak
            usersResource.get(keycloakId).update(user); //Đẩy hồ sơ đã sửa ngược lại lên Keycloak để lưu thay đổi.
            log.info("Updated Keycloak user enabled={} for id={}", !locked, keycloakId); // Ghi log
        } catch (Exception ex) { // Nếu lỗi kết nối Keycloak
            log.error("Failed to lock/unlock user on Keycloak: {}", ex.getMessage()); // Ghi log lỗi
            throw new AppException(ErrorCode.KEYCLOAK_ERROR, "Lỗi cập nhật trạng thái trên Keycloak: " + ex.getMessage()); // Ném lỗi 502
        }
    }

    public void resetPassword(String keycloakId, String newPassword) { // Đặt lại mật khẩu mới trên Keycloak
        if (keycloakId == null || keycloakId.isBlank()) return; // Bỏ qua nếu không có keycloakId
        try {
            ///một đối tượng đại diện cho endpoint API của một người dùng cụ thể trong một Realm (xác định thông qua userId hoặc keycloakId).\
            /// cung cấp những phương thức để thực hiện thao tác trực tiếp lên user
            UsersResource usersResource = getUsersResource(); // Lấy UsersResource
            CredentialRepresentation credential = new CredentialRepresentation(); // 1 đối tượng đại diện cho xác thực người dùng của keylock
            credential.setType(CredentialRepresentation.PASSWORD); // Loại password
            credential.setValue(newPassword); // Gán mật khẩu mới
            credential.setTemporary(false); // Mật khẩu vĩnh viễn
            usersResource.get(keycloakId).resetPassword(credential);// Gọi API của Keycloak để ghi đè mật khẩu mới cho user có ID tương ứng.
            log.info("Reset password on Keycloak for user id={}", keycloakId); // Ghi log
        } catch (Exception ex) { // Nếu lỗi
            log.error("Failed to reset password on Keycloak: {}", ex.getMessage()); // Ghi log lỗi
            throw new AppException(ErrorCode.KEYCLOAK_ERROR, "Lỗi reset mật khẩu trên Keycloak: " + ex.getMessage()); // Ném lỗi 502
        }
    }

    public String findUserIdByUsernameOrEmail(String username, String email) { // Tìm UUID trên Keycloak theo username hoặc email
        try {
            UsersResource usersResource = getUsersResource(); // Lấy UsersResource
            if (username != null && !username.isBlank()) { // Nếu có username
                List<UserRepresentation> list = usersResource.searchByUsername(username, true); // Tìm theo username
                if (list != null && !list.isEmpty()) { // Nếu tìm thấy
                    return list.get(0).getId(); // Trả về UUID của user đầu tiên khớp
                }
            }
            if (email != null && !email.isBlank()) { // Nếu chưa thấy thì tìm tiếp theo email
                List<UserRepresentation> list = usersResource.searchByEmail(email, true); // Tìm theo email
                if (list != null && !list.isEmpty()) { // Nếu tìm thấy
                    return list.get(0).getId(); // Trả về UUID
                }
            }
        } catch (Exception ex) { // Nếu lỗi kết nối Keycloak
            log.warn("Could not find user on Keycloak by username/email: {}", ex.getMessage()); // Ghi log cảnh báo
        }
        return null; // Không tìm thấy thì trả về null
    }

    public void deleteUser(String keycloakId) { // Xóa user trên Keycloak
        if (keycloakId == null || keycloakId.isBlank()) return; // Bỏ qua nếu không có keycloakId
        try {
            UsersResource usersResource = getUsersResource(); // Lấy UsersResource
            usersResource.get(keycloakId).remove(); // Gọi API xóa user khỏi Keycloak
            log.info("Deleted Keycloak user id={}", keycloakId); // Ghi log
        } catch (Exception ex) { // Nếu lỗi
            log.warn("Could not delete user on Keycloak: {}", ex.getMessage()); // Ghi log cảnh báo
        }
    }

    public void logoutUser(String keycloakId) { // Đăng xuất toàn bộ phiên đăng nhập của User trên Keycloak
        if (keycloakId == null || keycloakId.isBlank()) return; // Bỏ qua nếu không có keycloakId
        try {
            UsersResource usersResource = getUsersResource(); // Lấy UsersResource
            usersResource.get(keycloakId).logout(); // Thu hồi mọi session đang mở của user trên Keycloak
            log.info("Logged out all sessions on Keycloak for user id={}", keycloakId); // Ghi log
        } catch (Exception ex) { // Nếu lỗi
            log.warn("Could not logout user sessions on Keycloak: {}", ex.getMessage()); // Ghi log cảnh báo
        }
    }

    public TokenResponse loginDirect(String username, String password) { // Đăng nhập trực tiếp (grant_type=password) lấy Token từ Keycloak
        String tokenUrl = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/token"; // URL lấy token của Keycloak

        HttpHeaders headers = new HttpHeaders(); // Tạo 1 đối tượng  HTTP Headers rỗng chứa các thông tin request sắp gửi sang keycloak
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED); //thiết lập kiểu dữ liệu gửi đi 
        //  Định dạng form-urlencoded theo chuẩn OAuth2 ( bắt buộc khi gọi API lấy token)

        //Tạo một danh sách lưu cặp Khóa - Giá trị (Key-Value) chuyên dùng để chứa dữ liệu cho định dạng form-urlencoded ở trên
        MultiValueMap<String, String> map = new LinkedMultiValueMap<>(); 
        map.add("grant_type", "password"); // báo keyclock biết -- xin cấp token lần này là dùng trực tiếp tên đăng nhập và mật khẩu 
        map.add("client_id", clientId); // Client ID (iam-frontend)
        map.add("username", username); // Tên đăng nhập 
        map.add("password", password); // Mật khẩu

         
	    // Gộp cả phần dữ liệu (map) và phần định dạng (headers) lại thành một gói tin HTTP (HttpEntity) hoàn chỉnh.
        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(map, headers); // Đóng gói request

        try {//Dùng công cụ restTemplate của Spring gửi một lệnh HTTP POST tới địa chỉ tokenUrl, mang theo gói tin request,
             // và yêu cầu Spring tự động dịch chuỗi JSON mà Keycloak trả về thành một đối tượng Map.
            ResponseEntity<Map> response = restTemplate.postForEntity(tokenUrl, request, Map.class); // Gửi POST sang Keycloak
            Map<String, Object> body = response.getBody(); // Lấy JSON body trả về
            if (body != null) { // Nếu có dữ liệu
                return TokenResponse.builder() // Trả về TokenResponse chứa token thật của Keycloak
                        .accessToken((String) body.get("access_token")) // Lấy access token từ keylock trả về , ép kiểu sang kiểu String
                        .refreshToken((String) body.get("refresh_token")) // Lấy refresh_token , ép kiểu sang kiểu String tương tự 
                        .tokenType((String) body.get("token_type")) // Lấy loại token (thường Keycloak trả về chữ "Bearer").
                        .expiresIn(Long.valueOf(body.get("expires_in").toString())) // Lấy thời gian hết hạn (giây)
                        .build();
            }
            throw new AppException(ErrorCode.INVALID_CREDENTIALS); // Rỗng -> báo sai thông tin đăng nhập
        } catch (Exception ex) { // Nếu Keycloak từ chối (sai mật khẩu hoặc tài khoản bị khóa)
            log.error("Direct login failed on Keycloak: {}", ex.getMessage()); // Ghi log lỗi
            throw new AppException(ErrorCode.INVALID_CREDENTIALS, "Tài khoản hoặc mật khẩu không chính xác trên Keycloak"); // Ném lỗi 401
        }
    }

    public TokenResponse refreshKeycloakToken(String refreshToken) { // Làm mới Access Token từ Keycloak
        String tokenUrl = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/token"; // URL token endpoint

        HttpHeaders headers = new HttpHeaders(); // Tạo HTTP Headers thiết lập kiểu dữ liệu gửi đi là application/x-www-for-urlencoded
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED); // Định dạng form-urlencoded
  
        //Cấu trúc Map đặc biệt của Spring (một key có thể chứa nhiều value),
        //dùng chuẩn xác để RestTemplate tự động serialize dữ liệu thành dạng form (key1=val1&key2=val2).
        MultiValueMap<String, String> map = new LinkedMultiValueMap<>(); // Đóng gói dữ liệu Form Body
        map.add("grant_type", "refresh_token"); // báo cho keylock biết gọi API lần này là để làm mới token
        map.add("client_id", clientId); //Truyền mã định danh của client (ví dụ: iam-frontend)
        map.add("refresh_token", refreshToken); // Chuỗi refresh_token cũ

        
        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(map, headers); // Đóng gói request

        try {
            ResponseEntity<Map> response = restTemplate.postForEntity(tokenUrl, request, Map.class); // Gọi Keycloak
            Map<String, Object> body = response.getBody(); // Lấy JSON trả về
            if (body != null) {
                return TokenResponse.builder() // Trả về cặp token mới
                        .accessToken((String) body.get("access_token"))
                        .refreshToken((String) body.get("refresh_token"))
                        .tokenType((String) body.get("token_type")) // thường là bearer :...
                        .expiresIn(Long.valueOf(body.get("expires_in").toString()))
                        .build();
            }
            throw new AppException(ErrorCode.TOKEN_INVALID); // Lỗi token 
        } catch (Exception ex) { // Nếu refresh_token hết hạn hoặc đã bị hủy
            log.error("Refresh token failed on Keycloak: {}", ex.getMessage()); // Ghi log lỗi
            throw new AppException(ErrorCode.TOKEN_EXPIRED, "Refresh token Keycloak đã hết hạn hoặc không hợp lệ"); // Ném lỗi 401
        }
    }

    public void logoutToken(String refreshToken) { // Hủy phiên đăng nhập trên Keycloak bằng refresh_token
        if (refreshToken == null || refreshToken.isBlank()) return; // Bỏ qua nếu không có refresh_token
        String logoutUrl = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/logout"; // URL logout của Keycloak
 
        //• Khởi tạo một đối tượng chứa các thông tin tiêu đề (Header) cho gói tin HTTP sắp gửi đi.
        HttpHeaders headers = new HttpHeaders(); // Tạo HTTP Headers
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        // Gán kiểu nội dung (Content-Type) trong Header là application/x-www-form-urlencoded
         //Chuẩn OIDC bắt buộc gửi dữ liệu đăng xuất qua POST dưới dạng form URL-encoded.

        MultiValueMap<String, String> map = new LinkedMultiValueMap<>(); // Tạo body form
        map.add("client_id", clientId);// Thêm tham số client_id (lấy từ biến cấu hình, ví dụ iam-frontend) vào form để Keycloak biết ứng dụng nào đang gửi yêu cầu đăng xuất., 
        map.add("refresh_token", refreshToken); // Refresh token cần hủy

        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(map, headers); // Đóng gói request
        try {
            restTemplate.postForEntity(logoutUrl, request, String.class); // Gửi POST yêu cầu Keycloak đóng session
            log.info("Successfully revoked session on Keycloak via logout endpoint"); // Ghi log thành công
        } catch (Exception ex) { // Nếu gọi logout lỗi
            log.warn("Failed to call Keycloak logout endpoint: {}", ex.getMessage()); // Ghi log cảnh báo
        }
    }

    public String getLoginPageUrl() { // Trả về đường dẫn trang đăng nhập SSO của Keycloak
        return loginPageUrl;
    }
}
