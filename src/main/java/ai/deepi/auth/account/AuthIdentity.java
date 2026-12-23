package ai.deepi.auth.account;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** 계정에 연결된 로그인 수단. provider는 local, naver, kakao, google, github */
@Entity
@Table(name = "auth_identities")
public class AuthIdentity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Integer id;

    private Integer userId;

    private String provider;

    private String providerUid;

    // 제공자가 전달한 값. 소유 확인 여부와 무관하므로 참고용으로만 저장
    private String email;

    protected AuthIdentity() {}
}
