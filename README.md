# layerscan

**An evidence-collecting triage assistant for SAST alerts.** For each alert, layerscan gathers evidence from the code, the project configuration and the deployment setup, and recommends a disposition. It recommends; a human decides.

## Why

In practice, most SAST alerts a developer triages turn out to be false positives, and the reasons behind each decision live in people's heads. The next person who sees the same alert starts over. Worse, the deciding evidence is often not in the flagged line at all: it is in a servlet filter registered in `web.xml`, in which module the code belongs to, or in an nginx rule that blocks a file from being served. layerscan makes that evidence explicit, per alert, with file and line, so a decision can be checked and explained.

## How it works

```
 source dir ─┐                 ┌─ detectors ──> alerts
 deploy dir ─┼─> index ────────┤
 nginx.conf ─┘  (Java, MyBatis │
                 XML, JSP,     └─ evidence collectors (per judgment axis)
                 web.xml,                │
                 filters,                v
                 deploy files)   rule table per category ──> disposition + confidence
                                         │                    + rationale draft
                                         v
                                 console report / --plain / SARIF / eval
```

Every alert is judged on six axes. Each piece of evidence says whether it **raises** or **lowers** the risk (or is **unknown**), how **strong** it is, and **where** it was found.

| Axis | Question | In this MVP |
|---|---|---|
| ① Input source | Can a request value reach this point unchanged? | yes |
| ② Output context | Where does the value end up (HTML body, JS string, SQL)? | yes |
| ③ Intermediate defense | Does a registered filter cover this request path? | yes |
| ④ Security use | Is this value used for a security decision? | later |
| ⑤ Ownership | Is this our code? For deploy files: *is this a build artifact or a leftover backup/dump?* | yes |
| ⑥ Control | Is the risk controlled outside the code (e.g. the web server denies access)? | yes (nginx) |

| Disposition | Meaning |
|---|---|
| `CONFIRMED` | The evidence shows the risk is real. |
| `NEEDS_REVIEW` | Evidence is missing or conflicting. A human must look. |
| `LIKELY_FALSE_POSITIVE` | Strong evidence that the alert is not a real risk. |
| `CONTROLLED_ELSEWHERE` | The risk exists in the artifact but is blocked outside the code. |
| `NOT_OWN_CODE` | The flagged code is not ours (e.g. generated or third-party). Test code is `NEEDS_REVIEW`: it may still be deployed. |
| `POLICY_EXEMPT` | Handled in bulk by an organization policy, not by evidence. |

When evidence is missing, layerscan says `NEEDS_REVIEW` instead of guessing.

## Rules in this MVP

| Rule | Detects | Category |
|---|---|---|
| `CODE-001` | MyBatis `${}` string substitution (SQL injection) | SQLI, CWE-89 |
| `CODE-002` | Unescaped output: JSP EL (`${param.x}`, `<c:out escapeXml="false">`) and `@ResponseBody` methods returning a string built from a request parameter (XSS) | XSS, CWE-79 |
| `DEP-001` | Dangerous files in the deploy folder (backups, dumps, archives) and whether nginx serves or denies them | ARTIFACT, CWE-530 |

## Quick start

Requires Java 21.

```
./gradlew build          # Windows: gradlew.bat build
./gradlew installDist
```

The launcher is `build/install/layerscan/bin/layerscan` (`layerscan.bat` on Windows).

```
# source code only
layerscan scan --src samples/vuln-groupware

# plus a deploy folder and the nginx config that serves it
layerscan scan --src samples/vuln-groupware \
    --deploy samples/vuln-groupware/deploy/legacy \
    --nginx  samples/vuln-groupware/deploy/legacy/nginx.conf

# SARIF 2.1.0 to a file (judgment details are in result.properties, "layerscan/..." keys)
layerscan scan --src samples/vuln-groupware --format sarif --output build/layerscan.sarif
```

- `scan` needs `--src` or `--deploy` (or both). `--nginx` requires `--deploy`. `--target` and `--import` are accepted but not supported in this MVP.
- `--plain` shows the alert list only (location, rule, message) and hides dispositions, confidence, evidence and rationale, in the console and in SARIF. It exists for a comparison study (see [Research use](#research-use)). The exit code does not change.
- `--output <file>` writes the same content as standard output to a UTF-8 file. Line endings are always `\n`.

| Exit code | `scan` | `eval` |
|---|---|---|
| 0 | no `CONFIRMED` alert | no miss, false positive, mismatch or unexpected alert |
| 1 | at least one `CONFIRMED` alert | at least one of those |
| 2 | input or execution error | input, ground-truth format or execution error |

## Example output

Sample set 8 has the same controller code in two modules. Module A registers an XSS filter for `/board/*` in `web.xml`; module B registers only a logging filter. Same alert, different evidence, different disposition (trimmed; messages are in Korean):

```
[LIKELY_FALSE_POSITIVE / MEDIUM] XSS CWE-79  module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/BoardController.java:37  [모듈: module-a-mvc]
  경고: CODE-002 (builtin:CODE-002) @ResponseBody 메서드 BoardController.preview가 파라미터(name)를 넣은 문자열을 반환한다 (produces=text/html;charset=UTF-8)
  근거 (4):
    - ① 입력 출처 | 위험 올림 | 강 | 해당 줄: 요청 값 name
    - ② 출력 맥락 | 위험 올림 | 강 | 파일 전체: HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력
    - ③ 중간 방어 | 위험 내림 | 강 | 프로젝트 설정: 모듈 module-a-mvc에 XSS 필터 CommonXssFilter 등록, 범위 /board/*  @ module-a-mvc/src/main/webapp/WEB-INF/web.xml:39
  소명 초안: 모듈 module-a-mvc에 XSS 필터 CommonXssFilter 등록, 범위 /board/* (module-a-mvc/src/main/webapp/WEB-INF/web.xml:39). 요청 값이 필터를 거친다. 필터 구현 내용은 확인하지 않았다 (① 요청 값 name).

[CONFIRMED / MEDIUM] XSS CWE-79  module-b-auth/src/main/java/io/layerscan/sample/auth/AuthPreviewController.java:16  [모듈: module-b-auth]
  경고: CODE-002 (builtin:CODE-002) @ResponseBody 메서드 AuthPreviewController.preview가 파라미터(name)를 넣은 문자열을 반환한다 (produces=text/html;charset=UTF-8)
  근거 (4):
    - ① 입력 출처 | 위험 올림 | 강 | 해당 줄: 요청 값 name
    - ② 출력 맥락 | 위험 올림 | 강 | 파일 전체: HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력
    - ③ 중간 방어 | 위험 올림 | 약 | 프로젝트 설정: 모듈 module-b-auth에서 XSS 필터 등록 확인 안 됨 (web.xml·FilterRegistrationBean 확인) - 등록된 필터(RequestLoggingFilter)는 방어 목록에 없음
  소명 초안: 요청 값 name가 HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력. 중간 방어: ③ 근거 참고.
```

How to read the output:

| In the output | Meaning |
|---|---|
| `[LIKELY_FALSE_POSITIVE / MEDIUM]` | Disposition / confidence |
| `[모듈: …]` | Module the file belongs to |
| `경고:` | Alert: rule id, rule source, and what the detector saw |
| `근거 (4):` | Evidence (count). Each line: axis \| effect \| strength \| scope: detail `@ location` |
| `① 입력 출처` · `② 출력 맥락` · `③ 중간 방어` | ① Input source · ② Output context · ③ Intermediate defense |
| `위험 올림` · `위험 내림` | Raises risk · lowers risk |
| `강` · `약` | Strong · weak |
| `해당 줄` · `파일 전체` · `프로젝트 설정` | Scope of the evidence: the flagged line · the whole file · project configuration |
| `소명 초안:` | Draft rationale, written from the evidence, for the person who closes the alert |

**Why this matters:** a line-level tool reports both alerts identically. The deciding fact, which filter is registered for which module and path, sits in a configuration file outside the flagged line.

## Sample app & ground truth

> **`samples/vuln-groupware` is intentionally vulnerable code for learning and evaluation. Do not deploy it.** Its docker-compose binds every port to `127.0.0.1` only.

A small groupware-like app (board, notices, users, attachments, login) with two modules (Spring MVC + MyBatis + JSP, and Spring Boot) and two deploy setups (`deploy/legacy`, `deploy/hardened`). It is organized in sets; each set holds vulnerable and safe variants of the same pattern:

| Set | Pattern | Covered by MVP rules |
|---|---|---|
| 1 | SQL injection via MyBatis `${}` | yes |
| 2 | XSS in JSP and JSON responses | yes |
| 3 | Authorization by trusted identifier | no |
| 4 | Excessive response fields | no |
| 5 | Files left in the deploy folder | yes (`DEP-001`; the drift case is not) |
| 6 | Account enumeration by response | no |
| 7 | Resource release | no |
| 8 | XSS with different defenses per module | yes |

`samples/vuln-groupware/ground-truth.csv`:

| Column | Meaning |
|---|---|
| `set_id`, `variant` | set number; `vuln` / `safe` per point, `extra` for out-of-scope findings |
| `file`, `line` | path relative to the sample root (or URL for response checks); `-` when there is no line |
| `rule_hint` | the rule expected to raise it (`-` if none) |
| `category`, `cwe` | category used for matching; CWE for reference only |
| `expected` | the expected disposition |
| `decisive_axis`, `note` | which axis decides, and why |

The ground truth records **technical correctness only**. How an organization chooses to handle a finding (accept, defer, exempt by policy) is a separate question.

## Evaluation

`eval` runs the same pipeline as `scan` and compares the dispositions with the ground truth:

```
layerscan eval --truth samples/vuln-groupware/ground-truth.csv --src samples/vuln-groupware \
    [--deploy <dir> [--nginx <conf>]] [--output <file>]
```

Alerts and rows are matched by category and location (same file and line; for Java, the same method; for MyBatis XML, the same SQL element; for deploy files, the same path). Confidence is not evaluated.

| Run | Rows evaluated | Not seen in this run | Out of MVP scope | Disposition match | Missed | False positive | Mismatch | Safe rows without alert | Alerts not in ground truth |
|---|---|---|---|---|---|---|---|---|---|
| `--src` | 9 | 3 | 16 | **7/7** | 0 | 0 | 0 | 2 | 0 |
| `--src` + `deploy/legacy` | 10 | 2 | 16 | **8/8** | 0 | 0 | 0 | 2 | 0 |
| `--src` + `deploy/hardened` | 11 | 1 | 16 | **9/9** | 0 | 0 | 0 | 2 | 0 |

- **Out of MVP scope (16 of 28 rows):** sets 3, 4, 6, 7, the drift case in set 5, and three `extra` rows. There are no rules for them yet; they are counted and listed, not scored.
- **Not seen in this run:** deploy rows for a deploy folder that was not given (e.g. `hardened` rows when only `legacy` is scanned).
- **Safe rows without alert (2):** a JSON endpoint, and the page line that inserts its value with `textContent`. The built-in rules do not flag either; these rows are there for external tools that do. This is not counted as an error.
- These numbers come from a sample written together with the tool. They show that the rules behave as designed on known cases, not how well they generalize to other code.

## Known limitations

When evidence is missing, layerscan says `NEEDS_REVIEW` instead of guessing. These are the places where it currently has to:

**Code analysis**
- Inter-procedural tracking follows direct calls within the project, up to 3 levels, and only for values passed unchanged. A value that is transformed (`name.trim()`, a helper call) is `UNKNOWN`.
- No tracking through model attributes (controller → JSP).
- JSP files are not linked to request paths, so filter coverage (③) for JSP alerts is `UNKNOWN`.
- Message converter configuration is not checked; `@ResponseBody` output context relies on `produces`.
- `ResponseEntity<String>` and `HttpServletResponse.getWriter()` output are not detected.
- Spring Boot filter registration (`FilterRegistrationBean`) is matched by simple class name (no fully-qualified name resolution).
- `@WebFilter`, `@Component` filters and Spring Security filter chains are not supported.
- Defense filters are recognized from a list of known filter class names (`src/main/resources/defenses.yml`); their implementation is not inspected.

**Deploy & nginx**
- nginx: `include`d files, nested `location`/`if` blocks, multiple `server` blocks, `alias`, `try_files`/`map`/variables and server-level `return` are not evaluated. When no `location` matches, the result is `UNKNOWN`.
- The deploy folder is assumed to be the document root; the nginx `root` path is not checked against it.
- `.gz` files next to their originals are recognized by name and location only; contents are not compared.
- No live response check (the RUN layer is not implemented), so `CONFIRMED` and `CONTROLLED_ELSEWHERE` deploy dispositions are at most `MEDIUM` confidence.

**Output**
- Console messages and rationale drafts are in Korean; Korean particle agreement in drafts is not handled.
- SARIF paths are relative to `--src` (no `originalUriBaseIds`), and results carry no fingerprints (the alert id is in `properties["layerscan/alertId"]`).

## Roadmap

- SARIF import (Semgrep and other tools), with CWE-based mapping
- Response layer: account enumeration by response comparison (`RUN-002`), against `localhost` only
- Deploy drift: files in the deploy folder that the build no longer produces (`DEP-003`)
- Wider inter-procedural tracking
- HTML report
- GitHub Actions
- English messages

## Research use

layerscan will be used in a small comparison study of how evidence changes developers' alert triage: accuracy, time, and confidence. Participants see either the plain alert list (`--plain`, condition A) or the evidence report (condition B). No results yet.

## License

MIT. See [LICENSE](LICENSE).
