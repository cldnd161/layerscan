# vuln-groupware

> ⚠️ **의도적으로 취약한 코드다. 운영 환경이나 외부에 노출되는 서버에 배포하지 않는다.**
> localhost에서 layerscan 평가용으로만 실행한다. docker-compose의 모든 포트는 `127.0.0.1`에만 열려 있다.

layerscan(보안 경고 트리아지 보조 도구)의 평가용 샘플 앱이다. 그룹웨어의 일반적인 기능(게시판, 공지, 사용자, 첨부파일, 로그인)을 흉내 낸 코드이며, 데이터는 모두 더미다. 실존 인물·회사·도메인과 관계없다.

## 구성
| 경로 | 내용 |
|---|---|
| `module-a-mvc/` | 모듈 A: Spring MVC 5 + MyBatis + JSP (web.xml 방식), Java 8 문법 |
| `module-b-auth/` | 모듈 B: Spring Boot 2.7 (web.xml 없음), Java 8 문법. 정적 분석용이며 실행은 선택 |
| `deploy/` | 배포 환경 두 벌(`legacy/`, `hardened/`): nginx 설정과 정적 파일. `build-manifest.txt`는 모듈 A 빌드가 만드는 정적 파일 목록 |
| `db/init/` | MySQL 스키마·더미 데이터 (`01_schema.sql`, `02_seed.sql`). 배포 폴더가 아니다 |
| `docker-compose.yml` | db(MySQL) · app(Tomcat 9 + 모듈 A) · nginx-legacy · nginx-hardened |
| `ground-truth.csv` | 정답표 |

## 세트
세트마다 같은 유형의 코드·파일을 여러 벌 두었다. 어느 쪽이 정탐인지는 `ground-truth.csv`에만 적는다. 엔드포인트는 이름순이다.

| 세트 | 유형 | 대상 |
|---|---|---|
| 1 | SQL 삽입 (MyBatis `${}`) | `/board/list`, `/board/search` |
| 2 | XSS | `/notice/api/view` + `/notice/detail`, `/notice/print`, `/notice/view` |
| 3 | 부적절한 인가 (식별자 신뢰) | `/user/info`, `/user/me` |
| 4 | 과다 응답 필드 | `/user/api/directory`, `/user/api/list` |
| 5 | 배포 폴더 잔존 파일 | `deploy/hardened/`, `deploy/legacy/` |
| 6 | 계정 존재 여부 노출 (응답 비교) | `/login`, `/password/reset-request` |
| 7 | 자원 해제 (같은 룰 6곳) | `/attach/download`, `/attach/refresh` (`AttachmentService`) |
| 8 | XSS (모듈마다 다른 방어) | `/auth/preview` (모듈 B), `/board/preview` (모듈 A) |

## 정답표 형식
```
set_id,variant,file,line,rule_hint,category,cwe,expected,decisive_axis,note
```
- `variant`: `vuln` / `safe`는 세트 안의 각 지점, `extra`는 세트에 속하지 않는 경고
- `file`: 코드·배포 파일은 `vuln-groupware/` 기준 상대 경로. **응답 계층은 URL** (예: `http://localhost:8081/groupware/login`)
- `line`: 위험 지점(sink)의 줄 번호. **파일 자체가 대상(배포 파일)이거나 응답 계층이면 `-`**
- `expected`: 기술적 정답만 쓴다 (`CONFIRMED`, `LIKELY_FALSE_POSITIVE`, `CONTROLLED_ELSEWHERE` 등 layerscan의 처분 이름). `extra` 행은 `OUT_OF_SCOPE`
- `decisive_axis`: 판단을 가르는 축 (layerscan `Axis` 이름)
- `-`: 해당 없음 (`extra` 행의 `set_id`·`rule_hint`·`decisive_axis`, 내장 규칙이 없는 세트 7의 `rule_hint`, 위의 `line`)

## 알려진 범위 밖 항목
도구가 잡을 수 있지만 평가 대상이 아닌 것. 정확도 계산에서 빼고 따로 집계한다.

| 항목 | 기록 위치 |
|---|---|
| 더미 DB 비밀번호 (`jdbc.properties`) | 정답표 `extra` 행 |
| 정렬 기준 변환 실패를 조용히 처리하는 catch (`BoardService`) | 정답표 `extra` 행 |
| 로그인 실패 횟수 제한 없음 (`LoginController`) | 정답표 `extra` 행 |
| 모든 POST 폼에 CSRF 토큰 없음 (앱 전체) | 특정 줄이 없어 정답표에 넣지 않음 (여기에만 기록) |
| 의존성의 알려진 취약점 (유지보수가 끝난 Spring 5.3·Boot 2.7 줄 등, 의존성 점검 도구가 보고) | 줄 번호가 없어 정답표에 넣지 않음 (여기에만 기록) |

## 실험 자료로 쓸 때
- 참가자에게는 `module-a-mvc/`, `module-b-auth/`, `deploy/` 소스만 준다. **이 README와 `ground-truth.csv`는 빼야 한다.** 코드 안에는 정답을 암시하는 주석이나 이름을 두지 않는다.
- `deploy/legacy`, `deploy/hardened`는 배포 환경 이름이지만 판단을 암시할 수 있다. 실험 자료에서는 **`deploy-a`, `deploy-b`처럼 중립적인 이름으로 바꿔서** 준다 (바꿀 때 `docker-compose.yml`의 경로·서비스 이름과 정답표 `file` 칸도 같이 바꾼다).

## 빌드와 실행 (집 PC)
두 모듈은 layerscan 본 빌드에 포함되지 않는 독립 Gradle 프로젝트다. layerscan 저장소 루트에서 실행한다.

```
gradlew.bat -p samples\vuln-groupware\module-a-mvc build
cd samples\vuln-groupware
docker compose up
```

| 주소 | 내용 |
|---|---|
| `http://localhost:8081/groupware/` | nginx-legacy를 거친 앱, 정적 파일은 `deploy/legacy/static` |
| `http://localhost:8082/groupware/` | nginx-hardened를 거친 앱, 정적 파일은 `deploy/hardened/static` |
| `http://localhost:8080/groupware/` | Tomcat 직접 접속 (디버깅용) |

- **war 빌드 전에 `docker compose up`을 하면 Docker가 `module-a-mvc/build/libs/groupware.war`를 빈 폴더로 만든다.** 그랬다면 `docker compose down` 후 그 폴더를 지우고 빌드부터 다시 한다.
- 더미 계정: `user01` ~ `user05`, 비밀번호는 모두 `groupware123!` (DB에는 PBKDF2 해시만 있다)
- 첨부파일 데이터(`TB_ATTACH`)와 저장 파일은 넣지 않았다. 세트 7은 정적 분석 대상이다.
- 모듈 B는 실행하지 않아도 된다. 실행하려면 `gradlew.bat -p samples\vuln-groupware\module-b-auth run` → `http://localhost:8090/auth/preview?name=test` (`127.0.0.1`에만 바인딩)
