package ai.deepi.auth.account;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** 계정. created_at은 DB가 기록하므로 매핑하지 않음 */
@Entity
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Integer id;

    // SNS 가입자는 제공자가 확인한 이메일이 없으면 NULL
    private String email;

    // 값 변경은 JdbcClient로만 수행
    @Column(insertable = false, updatable = false)
    private Instant emailVerifiedAt;

    // 인증 정책 도입 전 계정과 SNS 계정은 false. 인증하지 않아도 로그인 가능
    private boolean emailVerificationRequired;

    private String username;

    // SNS 전용 계정은 NULL
    private String passwordHash;

    protected User() {}
}
