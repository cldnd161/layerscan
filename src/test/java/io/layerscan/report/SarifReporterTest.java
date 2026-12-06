package io.layerscan.report;

import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;
import io.layerscan.model.UrlLocation;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** SARIF 2.1.0 출력: 손으로 만든 판단으로 필드 하나하나를 본다. 샘플 전체는 cli.SampleSarifScanTest. */
class SarifReporterTest {

    private static final FileLocation ZIP = FileLocation.of("deploy/hardened/static/backup_20240115.zip");
    private static final FileLocation CONF = new FileLocation("deploy/hardened/nginx.conf", 17);

    private static Judgment artifact() {
        Alert alert = new Alert("DEP-001:" + ZIP.path(), "builtin:DEP-001", Category.ARTIFACT, "CWE-530", ZIP,
                "압축 파일(.zip)", null);
        Evidence control = new Evidence(Axis.CONTROL, Effect.LOWERS, Strength.STRONG,
                "nginx가 접근 차단 (location ~* \\.(zip|bak)$ { deny all; })", CONF, ContextScope.DEPLOY,
                List.of(new TraceStep(new FileLocation("deploy/hardened/nginx.conf", 3), "root /srv; (상속)")));
        return new Judgment(alert, Disposition.CONTROLLED_ELSEWHERE, Confidence.MEDIUM, List.of(control),
                "nginx가 접근 차단 (…) (deploy/hardened/nginx.conf:17).", null);
    }

    private static Judgment xss(Disposition disposition, String path, int line, String module) {
        FileLocation at = new FileLocation(path, line);
        Alert alert = new Alert("CODE-002:" + path + ":" + line + ":5", "builtin:CODE-002", Category.XSS, "CWE-79",
                at, "JSP가 ${param.title}를 \"그대로\" 출력", module);
        Evidence output = new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG, "HTML 본문", at,
                ContextScope.LINE, List.of());
        return new Judgment(alert, disposition, Confidence.HIGH, List.of(output), "소명", null);
    }

    private final SarifReporter reporter = new SarifReporter("9.9.9");

    @Test
    void 문서_머리와_도구_정보() {
        String json = reporter.toJson(List.of(artifact()), false);

        assertThat(json).startsWith("""
                {
                  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                  "version": "2.1.0",
                  "runs": [
                    {
                      "tool": {
                        "driver": {
                          "name": "layerscan",
                          "version": "9.9.9",
                          "rules": [
                """);
        assertThat(json).doesNotContain("informationUri").endsWith("}\n");
    }

    @Test
    void 줄이_0이면_region이_없고_근거와_trace는_properties에_들어간다() {
        String json = reporter.toJson(List.of(artifact()), false);

        assertThat(json)
                .contains("\"ruleId\": \"DEP-001\"")
                .contains("\"level\": \"note\"")
                .contains("\"uri\": \"deploy/hardened/static/backup_20240115.zip\"")
                .doesNotContain("\"region\"")
                .contains("\"layerscan/disposition\": \"CONTROLLED_ELSEWHERE\"")
                .contains("\"layerscan/confidence\": \"MEDIUM\"")
                .contains("\"layerscan/category\": \"ARTIFACT\"")
                .contains("\"layerscan/cwe\": \"CWE-530\"")
                .doesNotContain("layerscan/module")      // 모듈을 모르면 키를 뺀다
                .contains("\"layerscan/rationale\": \"nginx가 접근 차단 (…) (deploy/hardened/nginx.conf:17).\"")
                .contains("\"axis\": \"CONTROL\"")
                .contains("\"effect\": \"LOWERS\"")
                .contains("\"strength\": \"STRONG\"")
                .contains("\"summary\": \"nginx가 접근 차단 (location ~* \\\\.(zip|bak)$ { deny all; })\"")
                .contains("\"scope\": \"DEPLOY\"")
                .contains("\"location\": \"deploy/hardened/nginx.conf:17\"")
                .contains("\"deploy/hardened/nginx.conf:3  root /srv; (상속)\"");
    }

    @Test
    void 줄이_있으면_startLine_처분별_level_규칙은_중복_없이_처음_나온_순서() {
        String json = reporter.toJson(List.of(
                xss(Disposition.CONFIRMED, "a/view.jsp", 9, "module-a"),
                artifact(),
                xss(Disposition.NEEDS_REVIEW, "a/print.jsp", 10, null),
                xss(Disposition.LIKELY_FALSE_POSITIVE, "a/list.jsp", 3, null)), false);

        assertThat(json.replaceAll("\\s+", ""))
                .contains("\"artifactLocation\":{\"uri\":\"a/view.jsp\"},\"region\":{\"startLine\":9}");
        assertThat(json.indexOf("\"id\": \"CODE-002\"")).isLessThan(json.indexOf("\"id\": \"DEP-001\""));
        assertThat(count(json, "\"id\": \"CODE-002\"")).isEqualTo(1);
        assertThat(json).contains("\"text\": \"이스케이프 없는 출력 (XSS)\"")
                .contains("\"text\": \"배포 폴더의 위험 파일\"")
                .contains("\"text\": \"JSP가 ${param.title}를 \\\"그대로\\\" 출력\"")
                .contains("\"layerscan/module\": \"module-a\"");
        assertThat(levels(json)).containsExactly("error", "note", "warning", "note");
    }

    @Test
    void plain이면_판정_속성과_모듈이_없고_level은_모두_warning() {
        String json = reporter.toJson(List.of(xss(Disposition.CONFIRMED, "a/view.jsp", 9, "module-a"), artifact()),
                true);

        assertThat(json).doesNotContain("layerscan/disposition").doesNotContain("layerscan/confidence")
                .doesNotContain("layerscan/rationale").doesNotContain("layerscan/evidence")
                // 함정: 모듈이 있는 경고라도 --plain에서는 모듈을 보이지 않는다 (근거 성격)
                .doesNotContain("layerscan/module").doesNotContain("module-a")
                .doesNotContain("CONFIRMED").doesNotContain("CONTROLLED_ELSEWHERE")
                .contains("\"layerscan/category\": \"XSS\"").contains("\"layerscan/cwe\": \"CWE-79\"");
        assertThat(levels(json)).containsExactly("warning", "warning");
    }

    @Test
    void alertId는_근거_리포트와_plain_둘_다_properties_맨_앞에_있다() {
        for (boolean plain : new boolean[]{false, true}) {
            String json = reporter.toJson(List.of(xss(Disposition.CONFIRMED, "a/view.jsp", 9, "module-a"), artifact()),
                    plain);

            assertThat(json.replaceAll("\\s+", ""))
                    .contains("\"properties\":{\"layerscan/alertId\":\"CODE-002:a/view.jsp:9:5\",")
                    .contains("\"properties\":{\"layerscan/alertId\":\"DEP-001:deploy/hardened/static/backup_20240115.zip\",");
        }
    }

    @Test
    void 함정_외부_도구_경고와_URL_위치() {
        Alert alert = new Alert("semgrep.xss:a.jsp:3", "sarif:semgrep", Category.OTHER, null,
                new UrlLocation("http://localhost:8080/board/view"), "외부 경고", null);
        String json = reporter.toJson(List.of(new Judgment(alert, Disposition.NEEDS_REVIEW, Confidence.LOW,
                List.of(), "확인 필요", null)), false);

        assertThat(json).contains("\"ruleId\": \"semgrep.xss\"")
                .contains("\"text\": \"semgrep.xss\"")             // 설명을 모르면 id 그대로
                .contains("\"uri\": \"http://localhost:8080/board/view\"")
                .doesNotContain("\"region\"").doesNotContain("layerscan/cwe")
                .contains("\"layerscan/evidence\": []");
    }

    @Test
    void uri는_공백과_한글만_퍼센트_인코딩하고_경로_문자는_그대로() {
        assertThat(SarifReporter.uri("module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp"))
                .isEqualTo("module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp");
        assertThat(SarifReporter.uri("deploy/static/backup_20240115.zip")).isEqualTo("deploy/static/backup_20240115.zip");
        assertThat(SarifReporter.uri("a b/공지.jsp")).isEqualTo("a%20b/%EA%B3%B5%EC%A7%80.jsp");
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + 1)) {
            n++;
        }
        return n;
    }

    private static List<String> levels(String json) {
        return json.lines().map(String::strip).filter(l -> l.startsWith("\"level\": "))
                .map(l -> l.substring("\"level\": \"".length(), l.lastIndexOf('"'))).toList();
    }
}
