# auth-service

Phase 04 공통 플랫폼 인증 서비스입니다. Java 25, PostgreSQL, Kafka가 필요합니다. 빌드와 검증은 `./gradlew check koverVerify`로 실행합니다. 통합 테스트는 Testcontainers와 로컬 HTTP 모의 서버를 사용합니다.

## 릴리스

- main에 있는 커밋에 `vX.Y.Z` 태그를 push하면 `release.yml`이 기존 CI를 다시 실행하고, 통과한 실행 JAR을 GitHub Release에 올립니다. 형식이 다르거나 main에 없는 커밋의 태그, 이미 릴리스(초안 포함)가 있는 태그는 실패하며 덮어쓰지 않습니다.
- 게시 job은 초안을 만들기 직전, 공개 직전, 공개 직후에 원격 태그가 빌드한 커밋을 가리키는지 확인하고 다르면 실패합니다. 공개 전에 실패하면 초안이 남으므로 사람이 확인해 지웁니다. 공개 후 확인이 실패하면 먼저 실제 릴리스 상태(공개 여부, 태그가 가리키는 커밋, 파일)를 확인합니다. 파일 잠금(Immutable Releases)을 켠 뒤에는 릴리스를 지워도 같은 태그 이름을 다시 쓸 수 없으므로 새 버전으로 복구합니다. 확인과 게시 사이의 짧은 틈은 코드로 막을 수 없으며, 저장소의 태그 보호 규칙(태그 수정·삭제 금지)으로 막습니다. 이 규칙은 별도로 설정해야 합니다.
- 올리는 파일은 `auth-service.jar`, `auth-service.jar.sha256`, 버전·커밋 SHA·SHA-256을 기록한 `auth-service.release.json`입니다. 받은 디렉터리에서 `sha256sum --check --strict auth-service.jar.sha256`으로 확인합니다.
- PR의 CI는 같은 파일을 만들어 검사하고 workflow artifact `release-auth-service`로 3일간 보관합니다. 릴리스는 만들지 않습니다.
- 저장소와 릴리스는 공개입니다. `scripts/release-package.sh`는 JAR의 리소스가 커밋된 `src/main/resources`와 다르거나 예상하지 않은 파일이 있으면 실패합니다.

## 실행 설정

- `spring.datasource.*`, `spring.kafka.bootstrap-servers`로 외부 저장소를 연결합니다. Flyway가 PostgreSQL 스키마를 관리합니다. Kafka에 `auth.account.events` 토픽을 준비합니다.
- `auth.oauth.issuer`는 HTTPS 발급자 URL입니다. `auth.oauth.signing-jwk`는 외부에 마운트한 RS256 개인 RSA JWK 경로입니다. JWK에는 `kid`, `alg=RS256`, `use=sig`가 필요합니다.
- `auth.oauth.clients[].id`, `jwks-uri`, `redirect-uri`, `user-scopes`, `service-scopes`로 환경별 OAuth 클라이언트를 구성합니다. BFF의 두 흐름은 각각 해당 종류의 scope를 명시합니다.
  - `social.relationship:read`·`social.relationship:write`(audience `social-service`)와 `content.catalog:read`·`content.catalog:write`(audience `content-service`)는 사용자 위임 scope라서 Authorization Code 흐름을 가진 `web-bff`만 받을 수 있습니다. `service-scopes`로는 등록할 수 없고 client credentials로 요청하면 `invalid_scope`입니다. 이 scope를 쓰려면 배포 설정의 `web-bff` `user-scopes`에 추가합니다.
  - D-V41-48~50에 따라 `svc-content`, `svc-activity`, `svc-user`의 `service-scopes`에는 `social.relationship.internal:read`(audience `social-service`)만 등록할 수 있습니다. 이 scope는 `client_credentials`로 발급합니다.
    - C2 차단 확인용 `svc-community`도 `private_key_jwt`와 `client_credentials`로 `social.relationship.internal:read`만 사용할 수 있습니다. 토큰의 대상은 `social-service`로 고정되며 다른 `audience` 또는 `resource`를 지정하면 `invalid_target`으로 거부합니다.
    - `svc-user`는 각 환경 `auth.oauth.clients[]`에 `svc-user`(`jwks-uri`, `service-scopes: social.relationship.internal:read`)를 등록해야 하며, social-service 허용 목록에 반영된 이후에 사용합니다.
  - `activity.record:read`와 `activity.record:write`(audience `activity-service`)는 `web-bff`의 `user-scopes`에만 등록할 수 있습니다. 사용자 위임에는 Authorization Code + PKCE를 사용합니다.
  - E1·Q-04(D-V41-09·104, DL-U01)에 따라 `user.profile.public:read`·`user.privacy:read`·`user.privacy:write`(audience `user-service`)와 DL-AI01·DL-A01(Duet-D75, D-V41-115)에 따라 `ai.info-desk:read`·`ai.info-desk.handoff:write`(audience `ai-agent-service`)는 사용자 위임 scope입니다. Authorization Code + PKCE 흐름을 가진 `web-bff`의 `user-scopes`에만 등록할 수 있으며 `service-scopes`로 등록하거나 `client_credentials`로 요청하면 거부(`invalid_scope`)됩니다. 해당 경로를 중계하는 환경의 `web-bff` `user-scopes`에 필요한 scope만 추가합니다.
  - community-v0.2.0 계약에 따라 `community.space:read`·`community.space:write`(audience `community-service`)는 사용자 위임 scope입니다. Authorization Code + PKCE 흐름을 가진 `web-bff`의 `user-scopes`에만 등록할 수 있으며 `client_credentials`로는 받을 수 없습니다(`invalid_scope`).
    - `community.access:check`(audience `community-service`)는 서비스 전용 scope입니다. 계약에 허용 클라이언트가 없어(`clients: []`) 정의만 두었습니다. 허용 클라이언트가 정해질 때까지 어떤 클라이언트에도 발급하지 않으며, `user-scopes`나 `service-scopes`에 넣으면 기동하지 않습니다. `svc-community`도 받을 수 없습니다.
  - `content.review:manage`·`content.category:manage`(audience `content-service`), `challenge:manage`(audience `challenge-service`), `badge:manage`(audience `reward-service`), `ai.agent:admin`·`ai.kill-switch:approve`·`ai.kill-switch:release`(audience `ai-agent-service`), `community.space:admin`(audience `community-service`)은 `kind: admin` scope입니다. `web-bff` `user-scopes`에만 등록할 수 있고 `service-scopes`나 Authorization Code 흐름이 없는 클라이언트에 넣으면 기동하지 않습니다. D-B16 및 D-V41-28에 따라 현재 `account.account_type = 'HUMAN'`이고 `account.administrator`가 참이며, 해당 로그인에서 관리자 MFA를 마쳐 `amr`에 `mfa`가 있는 사용자에게만 발급합니다.
    - 조건을 갖추지 못한 사용자의 요청은 거부하지 않고 해당 scope만 뺍니다(RFC 6749 §3.3). 토큰 응답의 `scope`로 실제 부여 범위를 확인합니다. 관리자 scope만 요청해 남는 resource scope가 없으면 토큰 요청이 `invalid_scope`입니다.
    - 인가 코드 저장 시점에 grant에서 빼고, 토큰 발급 시점에 다시 확인합니다. 코드 발급 뒤 역할이 회수되면 코드 교환은 `invalid_scope`입니다. client credentials로는 받을 수 없습니다(`invalid_scope`).
    - Refresh는 RFC 6749 §6을 따릅니다. 요청 `scope`는 원래 grant의 부분집합이어야 하며, 아니면 `invalid_scope`입니다. 교체 Refresh Token의 scope는 기존 Refresh Token과 같습니다. 관리자 scope는 refresh마다 `ROLE_ADMIN`, MFA, 현재 `account.administrator`를 한 번 판정해 발급할 Access Token에서만 뺍니다. 역할이 복원되면 다음 refresh부터 다시 발급합니다. 관리자 scope만 요청했는데 빼고 나서 남는 scope가 없으면 `invalid_scope`이며, Refresh Token은 그대로 유효합니다.
    - 매 refresh에서 다시 확인하므로 관리자 역할 회수는 관리자 scope에 한해 최대 Access Token 수명(15분) 안에 반영됩니다. 이미 발급된 Access JWT는 만료까지 유효합니다. 관리자 scope가 아닌 권한은 이 재확인 대상이 아닙니다. refresh로 받은 JWT의 `roles` claim은 로그인 시점 값을 유지하므로, 역할이 회수된 뒤에도 `ADMIN`이 남습니다(후속 작업). 관리자 권한 판단에는 `roles`가 아니라 관리자 scope를 사용합니다.
  - `svc-ai-agent`는 최소 권한 서비스 클라이언트(`private_key_jwt` + `client_credentials`, `redirect-uri` 없음)로 `auth.ai-account:provision`(audience `auth-service`), `ai.inference:invoke`(audience `ai-gateway`), `user.ai-profile:write`(audience `user-service`)만 등록할 수 있습니다. `svc-ai-gateway`는 `ai.task:read`(audience `ai-agent-service`)만 등록할 수 있습니다.
  - D-V41-105에 따라 `svc-challenge`는 최소 권한 서비스 클라이언트(`private_key_jwt` + `client_credentials`, `redirect-uri`·`user-scopes` 없음)로 `reward.badge:verify`(audience `reward-service`)만 등록할 수 있습니다. 다른 클라이언트나 `user-scopes`에 `reward.badge:verify`를 넣으면 기동하지 않습니다.
    - 운영 등록 절차(실제 값은 비밀 저장소·배포 설정에서만 관리하며 저장소에 넣지 않습니다):
      - `auth-service`는 `private_key_jwt`(RS256)만 사용하므로 클라이언트 비밀키(`client_secret`)를 두지 않습니다. `svc-challenge` 전용 RS256 개인 RSA JWK(2048비트 이상, `kid`·`alg=RS256`·`use=sig` 필수, 발급자 서명 키 및 타 서비스 키와 별도 생성)를 비밀 저장소에 등록해 `challenge-service`에만 마운트하고, 공개키만 `challenge-service`의 HTTPS JWKS 엔드포인트에 게시합니다.
      - `auth-service` 배포 환경의 `auth.oauth.clients[]`에 새 항목을 추가합니다(Spring Boot 환경변수 예시, `<N>`은 기존 목록 다음 인덱스):
        - `AUTH_OAUTH_CLIENTS_<N>_ID` (`auth.oauth.clients[<N>].id`): `svc-challenge`
        - `AUTH_OAUTH_CLIENTS_<N>_JWKS_URI` (`auth.oauth.clients[<N>].jwks-uri`): `challenge-service`가 공개키를 게시하는 HTTPS JWKS URI
        - `AUTH_OAUTH_CLIENTS_<N>_SERVICE_SCOPES` (`auth.oauth.clients[<N>].service-scopes`): `reward.badge:verify`
        - `redirect-uri`와 `user-scopes`는 비워 둡니다.
      - `auth-service` 설정을 반영해 재기동한 뒤, `reward-service`의 내부 배지 공개 보상 확인 API(`GET /api/v1/internal/badge-reward-eligibility/{badgeId}`)에서 `aud=reward-service`·`scope=reward.badge:verify`·`svc-challenge` 검증이 준비되면 `challenge-service`의 client assertion(`aud=<issuer>/oauth2/token`) 호출을 활성화합니다.
  - `account.account_type`(`HUMAN` 기본값 | `AI_AGENT`, V9)으로 AI 유저 계정을 구분합니다. `AI_AGENT` 계정은 이메일·비밀번호·관리자 권한을 가질 수 없으며 일반 로그인·OAuth 인가·관리자 MFA·비밀번호 재설정·소셜 로그인 경로가 차단됩니다.
  - 내부 AI 계정 프로비저닝 API(`POST /api/v1/internal/ai-accounts`, `GET /api/v1/internal/ai-accounts/{accountId}`)는 `auth-service` audience와 `auth.ai-account:provision` scope를 가진 `svc-ai-agent` 서비스 토큰으로만 호출할 수 있으며 `provisioningKey` 기준으로 멱등 생성합니다.
  - E1 계약의 `social.group:*`, `social.membership:read`는 결정 전까지 발급하지 않으며, 설정에 넣으면 기동하지 않습니다.
- `auth.account.minimum-password-length`, `maximum-failures`, `lock-duration`, `verification-lifetime`, `notification-url`, `verification-page`, `notification-timeout`을 지정합니다. 비밀번호와 잠금 정책 수치는 환경에서 정합니다.
- 가입·이메일 인증 API는 BFF의 서비스 Access Token을 요구합니다. `notification-url`은 이 단계에서 `POST /api/v1/emails` 모의 서버로 설정합니다.
- 인증 메일 요청에는 `svc-auth-service` 서비스 토큰(`notification.email:send`, audience `notification-service`)을 `Authorization: Bearer`로 첨부합니다. Auth는 자기 토큰 엔드포인트에 `private_key_jwt` client credentials로 토큰을 요청하므로 `auth.oauth.clients`에 `svc-auth-service`와 해당 `service-scopes`를 등록해야 하며, 없으면 기동하지 않습니다.
  - `auth.account.notification-client.jwk`: 비밀 저장소에서 마운트하는 `svc-auth-service` 전용 RS256 개인 RSA JWK 경로(`kid` 필수, 2048비트 이상). 발급자 서명 키와 별도 키를 사용하고, 공개키만 등록된 `jwks-uri`에 게시합니다.
  - `auth.account.notification-client.token-uri`: 토큰 요청 주소(선택). 기본값은 `<issuer>/oauth2/token`이며, 내부 주소로 호출할 때만 지정합니다. client assertion의 `aud`는 항상 `<issuer>/oauth2/token`입니다.
  - `auth.account.notification-client.refresh-skew`: 만료 전 갱신 여유(기본 `1m`, 토큰 수명의 절반을 넘지 않음).
  - 운영 요구사항: `notification-url`과 `token-uri`는 운영 환경에서 반드시 `https` 주소로 지정합니다. 애플리케이션은 로컬·테스트 모의 서버를 위해 `http`를 거부하지 않으므로, 평문 주소를 쓰면 서비스 토큰과 client assertion이 암호화 없이 전송됩니다. 내부망이라도 TLS(또는 mTLS 서비스 메시)를 거치는 주소만 배포 설정에 둡니다.
  - Notification 메일 접수와 토큰 발급은 2xx 응답만 성공으로 봅니다. 리다이렉트는 따라가지 않으며(토큰이 다른 호스트로 전달되지 않도록), 그 밖의 응답(3xx·4xx·5xx)은 상태 코드만 담은 예외로 실패시켜 Outbox 행을 남기고 재시도합니다. 오류 응답의 본문과 헤더는 읽거나 보관하지 않습니다.
  - client assertion 폼과 인증 링크가 든 메일 본문은 직접 직렬화한 바이트로 전송해 HTTP 메시지 컨버터를 거치지 않습니다. 따라서 `org.springframework` 로거를 DEBUG로 켜도 요청 본문이 로그에 기록되지 않습니다.
  - 토큰 엔드포인트 응답은 64KiB를 넘으면 파싱하지 않고 거부합니다. `access_token`은 RFC 6750 `b64token` 문자 집합(`A-Z a-z 0-9 - . _ ~ + /` 뒤에 `=` 패딩)과 최대 4096자를 만족해야 캐시·사용하며, 아니면 값을 담지 않은 오류로 처리합니다. Outbox는 예상하지 못한 예외도 예외 타입만 기록하고 행을 남겨 재시도합니다.
  - 운영 요구사항: 운영 JVM에서는 JDK HTTP 클라이언트 진단 로그를 꺼 둡니다. `-Djdk.httpclient.HttpClient.log`(특히 `headers`, `requests`, `content`, `all`)와 `-Djdk.internal.httpclient.debug`, `-Djdk.internal.httpclient.hpack.debug`, `-Djdk.internal.httpclient.websocket.debug`를 지정하지 않으며, `jdk.httpclient.*`·`jdk.internal.httpclient.*` System.Logger/JUL 로거도 DEBUG 이하로 켜지 않습니다. 이 옵션들은 애플리케이션 코드를 거치지 않고 `Authorization` 헤더와 요청 본문(client assertion, 인증 링크)을 기록할 수 있습니다.
  - 토큰은 인스턴스 메모리에 캐시하며, Notification이 401을 반환하면 캐시를 버리고 한 번만 재발급·재요청합니다. 그 외 실패는 Outbox 재시도에 맡깁니다. 토큰·assertion·응답 본문은 로그와 예외 메시지에 남기지 않습니다.
- `auth.account.verification-outbox-key`에는 비밀 저장소에서 동일 서비스 인스턴스들이 공유하는 Base64 인코딩 32바이트 AES 키를 주입합니다. 미발송 항목이 남아 있는 동안 같은 키를 유지합니다.
- Argon2id의 `auth.account.argon2.memory-kib`, `auth.account.argon2.iterations`, `auth.account.argon2.parallelism`은 각각 19456 KiB, 2회, 1부터 설정할 수 있습니다.

가입 시 계정과 이메일 Outbox 항목을 함께 기록합니다. Outbox에는 계정 ID와 AES-GCM으로 암호화한 인증 토큰을 저장합니다. 커밋 후 백그라운드에서 주소를 조회해 메일을 보내며, 재시도에는 같은 멱등 키를 사용합니다. 성공하거나 만료된 항목은 삭제합니다.

활성화와 Outbox 삽입은 같은 PostgreSQL 트랜잭션에 들어갑니다. Kafka 발행은 최소 한 번 전달하며 소비자는 이벤트 ID로 중복 제거합니다. Refresh Token 재사용을 감지하면 해당 토큰 계열을 폐기합니다. 이미 발급된 Access JWT는 15분 만료까지 유효합니다.

## 로그인 세션과 OP 로그아웃

- 사용자 액세스 토큰의 `sid`는 로그인 승인 건의 UUID v7이며 Refresh Token 회전 후에도 유지됩니다. 기존 토큰은 만료 전까지 이전 `sid`로 현재 세션을 표시할 수 있습니다.
- `auth.session:manage` 권한과 `auth-service` audience가 있는 사용자 토큰으로 `GET /api/v1/sessions`, `DELETE /api/v1/sessions/{sessionId}`, `DELETE /api/v1/sessions`를 호출합니다. 폐기된 세션은 갱신할 수 없으며, 이미 발급한 JWT는 하위 Resource Server에서 만료까지 유효할 수 있습니다.
- OIDC 로그아웃은 Discovery의 `end_session_endpoint`를 사용합니다. RP가 `id_token_hint`를 제공하는 경우 `auth.oauth.clients[].post-logout-redirect-uri`에 등록된 HTTPS URI로만 돌아갈 수 있습니다. URI 값은 환경에서 지정합니다.
- web-bff는 현재 브라우저에 토큰을 전달하지 않도록 `id_token_hint` 없이 로그아웃을 요청합니다. Spring Security의 OP는 이 요청에 힌트를 요구하므로 BFF와 OP 간 로그아웃 확인 흐름은 후속 작업입니다. Back-Channel Logout 전파는 D-C19 결정 이후 적용합니다.

## 관리자 MFA 브라우저 계약

- `POST /login`에서 활성 관리자 계정의 비밀번호가 확인되면 서버는 짧은 수명의 인증 대기 상태를 브라우저 세션에 저장하고 `/login/mfa`로 이동시킵니다. 이 상태로는 OP 로그인 또는 OAuth 인가를 완료할 수 없습니다. 이 화면은 최초 등록 시 인증 앱에 직접 입력할 Base32 키를 표시합니다.
- `GET /login/mfa`는 등록 또는 확인 화면을 표시합니다. `POST /login/mfa`는 동일 브라우저의 세션 및 CSRF 토큰과 폼 필드 `action`(`verify` 또는 `recover`), `code`를 받습니다. 챌린지가 없거나 만료됐으면 로그인으로 돌아갑니다. 확인 실패는 401, 계정 단위 시도 제한은 429입니다. 응답은 캐시하지 않습니다.
- 첫 TOTP 검증이 성공하면 관리자 OP 세션을 열고 일회용 복구 코드 목록을 한 번 표시합니다. 등록된 관리자의 다음 로그인에서는 TOTP를 검증한 뒤 저장된 인가 요청으로 돌아갑니다. 사용자 토큰의 `amr`는 관리자 MFA 성공 시 `["pwd","otp","mfa"]`입니다.
- 기기 분실 시 비밀번호 확인 후 복구 코드를 제출합니다. 서버는 복구 코드를 한 번만 소비하고, 같은 트랜잭션에서 이전 TOTP와 OP 세션 및 OAuth 갱신 권한을 폐기합니다. 새 TOTP 검증까지 관리자 세션을 발급하지 않습니다. 중단된 등록을 다른 브라우저에서 다시 시작하려면 비밀번호와 남아 있는 복구 코드가 필요합니다. 새 등록을 마치면 이전 복구 코드는 모두 폐기됩니다. 이미 발급된 자체 검증형 Access JWT의 만료는 기존 세션 정책을 따릅니다.
- `auth.mfa.encryption-key`(`AUTH_MFA_ENCRYPTION_KEY`)는 비밀 저장소에서 주입하는 별도의 Base64 인코딩 32바이트 AES 키입니다. 동일 환경의 인스턴스에서 같은 키를 사용합니다. 누락 시 관리자 MFA가 503으로 실패합니다. TOTP 키는 계정에 결합해 AES-GCM으로 암호화하며 복구 코드는 SHA-256 해시만 저장합니다. TOTP 키와 복구 코드가 포함되는 응답 및 코드 입력 요청 본문은 로깅 대상에서 제외합니다.
- `auth.mfa.challenge-lifetime` 기본값 `5m`, `maximum-failures` `3`, `lock-duration` `1m`, `hard-lock-failures` `10`, `backoff-multiplier` `2`, `past-steps` `1`(지원 범위 0~1), `recovery-code-count` `8`을 환경에서 설정할 수 있습니다. TOTP는 SHA-1, 6자리, 30초 간격을 사용합니다. 동일 계정에서 이미 수락한 시간 구간은 다시 수락하지 않습니다.
- MFA 오답 횟수는 계정 단위로 누적되며 대기 만료 후에도 유지됩니다. 기본 정책은 3회마다 1분, 2분, 4분 대기하며, 10회부터 TOTP 입력을 차단합니다. 복구 코드에도 같은 대기를 적용하고, 하드 잠금 상태의 복구 오답마다 추가 대기(기본 8분)를 적용합니다. 유효한 TOTP 검증 또는 복구 코드 소비가 성공하면 실패 횟수가 초기화됩니다. `maximum-failures`는 1~3, `hard-lock-failures`는 `maximum-failures` 이상 10 이하, `lock-duration`은 1분~1시간, `backoff-multiplier`는 2~4이며 계산된 최장 대기는 1일 이하만 허용합니다. 최초 등록 전 또는 복구 코드 소진 후 하드 잠금된 계정은 셀프서비스로 복구할 수 없으며 운영 재설정 절차는 후속 작업입니다.
- V6의 `account.administrator`는 로그인 시 기존 관리자 여부를 확인하기 위한 데이터 필드이며 기존 계정은 기본값 `false`를 사용합니다. 관리자 역할 부여 및 기존 세션을 함께 폐기하는 역할 변경 절차는 후속 작업입니다. 관리자 scope는 ADMIN 역할과 MFA 로그인을 모두 갖춘 사용자에게만 발급합니다(D-B16, 위 실행 설정 참조).
