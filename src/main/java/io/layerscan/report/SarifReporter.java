package io.layerscan.report;

import io.layerscan.LayerscanVersion;
import io.layerscan.model.Alert;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Location;
import io.layerscan.model.UrlLocation;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 판단 결과를 SARIF 2.1.0으로 쓴다 (12/3 P5-a). 구조는 OASIS SARIF 2.1.0의 sarifLog → runs → tool.driver / results.
 *
 * <ul>
 *   <li>경고 하나 = result 하나. 순서는 넘겨받은 판단 순서(콘솔과 같음).</li>
 *   <li>level: CONFIRMED → error, NEEDS_REVIEW → warning, 그 밖 → note. {@code plain}이면 모두 warning
 *       (level이 처분을 드러내므로).</li>
 *   <li>layerscan 고유 값은 result.properties의 {@code layerscan/…} 키에 둔다. {@code plain}이면
 *       disposition·confidence·module·rationale·evidence를 빼고 alertId·category·cwe만 남긴다.</li>
 *   <li>시간·절대 경로를 넣지 않고 맵 순서를 고정해, 같은 입력이면 바이트 단위로 같은 출력이 나온다.</li>
 * </ul>
 */
public final class SarifReporter {

    static final String SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    static final String TOOL_NAME = "layerscan";
    private static final String BUILTIN = "builtin:";
    private static final String PREFIX = "layerscan/";

    /** 내장 규칙의 짧은 설명. 여기 없는 규칙(외부 도구 등)은 규칙 id를 그대로 쓴다. */
    private static final Map<String, String> RULE_TEXT = Map.of(
            "CODE-001", "MyBatis ${} 치환 (SQL 삽입)",
            "CODE-002", "이스케이프 없는 출력 (XSS)",
            "DEP-001", "배포 폴더의 위험 파일");

    private final String toolVersion;

    public SarifReporter() {
        this(LayerscanVersion.VALUE);
    }

    SarifReporter(String toolVersion) {
        this.toolVersion = toolVersion;
    }

    /** SARIF 문서를 그대로 쓴다 (끝에 줄바꿈 하나, 줄 끝은 '\n'). */
    public void report(List<Judgment> judgments, boolean plain, PrintStream out) {
        out.print(toJson(judgments, plain));
        out.flush();
    }

    /** SARIF 문서 문자열. */
    public String toJson(List<Judgment> judgments, boolean plain) {
        return JsonWriter.write(log(judgments, plain));
    }

    /** UTF-8 바이트 (파일로 쓸 때). */
    public byte[] toBytes(List<Judgment> judgments, boolean plain) {
        return toJson(judgments, plain).getBytes(StandardCharsets.UTF_8);
    }

    private Map<String, Object> log(List<Judgment> judgments, boolean plain) {
        // rules는 결과에 처음 나온 순서대로, 중복 없이
        Map<String, Map<String, Object>> rules = new LinkedHashMap<>();
        List<Object> results = new ArrayList<>();
        for (Judgment judgment : judgments) {
            String ruleId = ruleId(judgment.alert());
            rules.computeIfAbsent(ruleId, SarifReporter::rule);
            results.add(result(judgment, ruleId, plain));
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", TOOL_NAME);
        driver.put("version", toolVersion);
        driver.put("rules", new ArrayList<Object>(rules.values()));

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);

        Map<String, Object> log = new LinkedHashMap<>();
        log.put("$schema", SCHEMA);
        log.put("version", "2.1.0");
        log.put("runs", List.of(run));
        return log;
    }

    private static Map<String, Object> rule(String ruleId) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("id", ruleId);
        rule.put("shortDescription", Map.of("text", RULE_TEXT.getOrDefault(ruleId, ruleId)));
        return rule;
    }

    private static Map<String, Object> result(Judgment judgment, String ruleId, boolean plain) {
        Alert alert = judgment.alert();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", ruleId);
        result.put("level", plain ? "warning" : level(judgment.disposition()));
        result.put("message", Map.of("text", alert.message()));
        result.put("locations", List.of(Map.of("physicalLocation", physicalLocation(alert.location()))));

        Map<String, Object> properties = new LinkedHashMap<>();
        // 경고 id는 맨 앞에 둔다. 규칙·경로·줄만 담고 판정 정보가 없어 --plain에도 넣는다 (12/4 P5-b)
        properties.put(PREFIX + "alertId", alert.id());
        if (!plain) {
            properties.put(PREFIX + "disposition", judgment.disposition().name());
            properties.put(PREFIX + "confidence", judgment.confidence().name());
        }
        properties.put(PREFIX + "category", alert.category().name());
        // 모르는 값(null)은 키를 빼서 "없음"과 "빈 값"이 섞이지 않게 한다
        if (alert.cwe() != null) {
            properties.put(PREFIX + "cwe", alert.cwe());
        }
        // 모듈은 판단을 가르는 근거 성격이라 --plain에서는 뺀다 (콘솔 --plain과 같게, 12/3 검수 질문 1)
        if (!plain && alert.module() != null) {
            properties.put(PREFIX + "module", alert.module());
        }
        if (!plain) {
            properties.put(PREFIX + "rationale", judgment.rationale());
            properties.put(PREFIX + "evidence", judgment.evidences().stream().map(SarifReporter::evidence).toList());
        }
        result.put("properties", properties);
        return result;
    }

    private static Map<String, Object> evidence(Evidence evidence) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("axis", evidence.axis().name());
        e.put("effect", evidence.effect().name());
        e.put("strength", evidence.strength().name());
        e.put("summary", evidence.summary());
        e.put("scope", evidence.scope().name());
        e.put("location", evidence.location().display());
        // 콘솔의 trace 줄과 같은 모양: "<경로:줄>  <설명>"
        e.put("trace", evidence.trace().stream().map(t -> t.location().display() + "  " + t.note()).toList());
        return e;
    }

    /** source가 "builtin:CODE-001"이면 "CODE-001". 그 밖은 경고 id의 규칙 부분. */
    static String ruleId(Alert alert) {
        if (alert.source().startsWith(BUILTIN)) {
            return alert.source().substring(BUILTIN.length());
        }
        return ConsoleReporter.ruleOf(alert.id());
    }

    static String level(Disposition disposition) {
        return switch (disposition) {
            case CONFIRMED -> "error";
            case NEEDS_REVIEW -> "warning";
            case LIKELY_FALSE_POSITIVE, CONTROLLED_ELSEWHERE, NOT_OWN_CODE, POLICY_EXEMPT -> "note";
        };
    }

    /** 파일이면 상대 경로 uri + 줄(0이면 region 생략), URL이면 uri만. */
    private static Map<String, Object> physicalLocation(Location location) {
        Map<String, Object> physical = new LinkedHashMap<>();
        switch (location) {
            case FileLocation file -> {
                physical.put("artifactLocation", Map.of("uri", uri(file.path())));
                if (file.line() > 0) {
                    physical.put("region", Map.of("startLine", file.line()));
                }
            }
            case UrlLocation url -> physical.put("artifactLocation", Map.of("uri", url.url()));
        }
        return physical;
    }

    /**
     * 표시 경로('/' 구분)를 상대 URI 참조로. 경로에 쓸 수 있는 문자(RFC 3986 pchar와 '/')는 그대로 두고
     * 나머지(공백, 한글 등)는 UTF-8 바이트를 %XX로 바꾼다. 샘플 경로는 바뀌는 문자가 없다.
     */
    static String uri(String path) {
        StringBuilder sb = new StringBuilder();
        for (byte b : path.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if (c < 0x80 && (Character.isLetterOrDigit(c) || "-._~/!$&'()*+,;=:@".indexOf(c) >= 0)) {
                sb.append((char) c);
            } else {
                sb.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return sb.toString();
    }
}
