package io.layerscan.model;

import java.util.Objects;

/**
 * 경고 하나. 외부 도구 결과든 내장 탐지기 결과든 같은 형태로 다룬다.
 *
 * @param source 출처. 예: "builtin:DEP-001", "sarif:semgrep"
 * @param cwe    CWE 번호. 외부 도구가 주지 않으면 null일 수 있다.
 * @param module 경고가 속한 모듈. 모르면 null이다 (빈 문자열은 쓰지 않는다).
 *               같은 룰이라도 모듈마다 방어 수단이 달라 판단이 갈리므로 기록한다.
 */
public record Alert(String id, String source, Category category,
                    String cwe, Location location, String message,
                    String module) {

    public Alert {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(location, "location");
        Objects.requireNonNull(message, "message");
        if (module != null && module.isBlank()) {
            throw new IllegalArgumentException("module이 비어 있다. 모듈을 모르면 null로 넘긴다: " + id);
        }
    }
}
