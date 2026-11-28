# auth-service

Phase 04 공통 플랫폼 인증 서비스입니다. Java 25, PostgreSQL, Kafka가 필요합니다. 빌드와 검증은 `./gradlew check koverVerify`로 실행합니다. 통합 테스트는 Testcontainers와 로컬 HTTP 모의 서버를 사용합니다.

## 실행 설정

- `spring.datasource.*`, `spring.kafka.bootstrap-servers`로 외부 저장소를 연결합니다. Flyway가 PostgreSQL 스키마를 관리합니다. Kafka에 `auth.account.events` 토픽을 준비합니다.
- `auth.oauth.issuer`는 HTTPS 발급자 URL입니다. `auth.oauth.signing-jwk`는 외부에 마운트한 RS256 개인 RSA JWK 경로입니다. JWK에는 `kid`, `alg=RS256`, `use=sig`가 필요합니다.
- `auth.oauth.clients[].id`, `jwks-uri`, `redirect-uri`, `user-scopes`, `service-scopes`로 환경별 OAuth 클라이언트를 구성합니다. BFF의 두 흐름은 각각 해당 종류의 scope를 명시합니다.
- `auth.account.minimum-password-length`, `maximum-failures`, `lock-duration`, `verification-lifetime`, `notification-url`, `verification-page`, `notification-timeout`을 지정합니다. 비밀번호와 잠금 정책 수치는 환경에서 정합니다. 관리자 scope 할당은 미확정입니다.
- 가입·이메일 인증 API는 BFF의 서비스 Access Token을 요구합니다. `notification-url`은 이 단계에서 `POST /api/v1/emails` 모의 서버로 설정합니다.

활성화와 Outbox 삽입은 같은 PostgreSQL 트랜잭션에 들어갑니다. Kafka 발행은 최소 한 번 전달하며 소비자는 이벤트 ID로 중복 제거합니다. Refresh Token 재사용을 감지하면 해당 토큰 계열을 폐기합니다. 이미 발급된 Access JWT는 15분 만료까지 유효합니다.
