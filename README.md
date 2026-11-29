# auth-service

Phase 04 공통 플랫폼 인증 서비스입니다. Java 25, PostgreSQL, Kafka가 필요합니다. 빌드와 검증은 `./gradlew check koverVerify`로 실행합니다. 통합 테스트는 Testcontainers와 로컬 HTTP 모의 서버를 사용합니다.

## 실행 설정

- `spring.datasource.*`, `spring.kafka.bootstrap-servers`로 외부 저장소를 연결합니다. Flyway가 PostgreSQL 스키마를 관리합니다. Kafka에 `auth.account.events` 토픽을 준비합니다.
- `auth.oauth.issuer`는 HTTPS 발급자 URL입니다. `auth.oauth.signing-jwk`는 외부에 마운트한 RS256 개인 RSA JWK 경로입니다. JWK에는 `kid`, `alg=RS256`, `use=sig`가 필요합니다.
- `auth.oauth.clients[].id`, `jwks-uri`, `redirect-uri`, `user-scopes`, `service-scopes`로 환경별 OAuth 클라이언트를 구성합니다. BFF의 두 흐름은 각각 해당 종류의 scope를 명시합니다.
- `auth.account.minimum-password-length`, `maximum-failures`, `lock-duration`, `verification-lifetime`, `notification-url`, `verification-page`, `notification-timeout`을 지정합니다. 비밀번호와 잠금 정책 수치는 환경에서 정합니다. 관리자 scope 할당은 미확정입니다.
- 가입·이메일 인증 API는 BFF의 서비스 Access Token을 요구합니다. `notification-url`은 이 단계에서 `POST /api/v1/emails` 모의 서버로 설정합니다.
- `auth.account.verification-outbox-key`에는 비밀 저장소에서 동일 서비스 인스턴스들이 공유하는 Base64 인코딩 32바이트 AES 키를 주입합니다. 미발송 항목이 남아 있는 동안 같은 키를 유지합니다.
- Argon2id의 `auth.account.argon2.memory-kib`, `auth.account.argon2.iterations`, `auth.account.argon2.parallelism`은 각각 19456 KiB, 2회, 1부터 설정할 수 있습니다.

가입 시 계정과 이메일 Outbox 항목을 함께 기록합니다. Outbox에는 계정 ID와 AES-GCM으로 암호화한 인증 토큰을 저장합니다. 커밋 후 백그라운드에서 주소를 조회해 메일을 보내며, 재시도에는 같은 멱등 키를 사용합니다. 성공하거나 만료된 항목은 삭제합니다.

활성화와 Outbox 삽입은 같은 PostgreSQL 트랜잭션에 들어갑니다. Kafka 발행은 최소 한 번 전달하며 소비자는 이벤트 ID로 중복 제거합니다. Refresh Token 재사용을 감지하면 해당 토큰 계열을 폐기합니다. 이미 발급된 Access JWT는 15분 만료까지 유효합니다.

## 로그인 세션과 OP 로그아웃

- 사용자 액세스 토큰의 `sid`는 로그인 승인 건의 UUID v7이며 Refresh Token 회전 후에도 유지됩니다. 기존 토큰은 만료 전까지 이전 `sid`로 현재 세션을 표시할 수 있습니다.
- `auth.session:manage` 권한과 `auth-service` audience가 있는 사용자 토큰으로 `GET /api/v1/sessions`, `DELETE /api/v1/sessions/{sessionId}`, `DELETE /api/v1/sessions`를 호출합니다. 폐기된 세션은 갱신할 수 없으며, 이미 발급한 JWT는 하위 Resource Server에서 만료까지 유효할 수 있습니다.
- OIDC 로그아웃은 Discovery의 `end_session_endpoint`를 사용합니다. RP가 `id_token_hint`를 제공하는 경우 `auth.oauth.clients[].post-logout-redirect-uri`에 등록된 HTTPS URI로만 돌아갈 수 있습니다. URI 값은 환경에서 지정합니다.
- web-bff는 현재 브라우저에 토큰을 전달하지 않도록 `id_token_hint` 없이 로그아웃을 요청합니다. Spring Security의 OP는 이 요청에 힌트를 요구하므로 BFF와 OP 간 로그아웃 확인 흐름은 후속 작업입니다. Back-Channel Logout 전파는 D-C19 결정 이후 적용합니다.
