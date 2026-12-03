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
import io.layerscan.model.Location;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;
import io.layerscan.model.UrlLocation;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ConsoleReporterTest {

    private static final Location MAPPER = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);
    private static final Alert ALERT = new Alert("CODE-001-1", "builtin:CODE-001", Category.SQLI, "CWE-89",
            MAPPER, "MyBatis ${} 사용", null);

    private final ConsoleReporter reporter = new ConsoleReporter();

    @Test
    void 근거가_없는_판단은_처분_확신도_위치와_근거_없음을_출력한다() {
        Judgment judgment = new Judgment(ALERT, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        String text = reporter.format(judgment);

        assertThat(text)
                .startsWith("[NEEDS_REVIEW / LOW] SQLI CWE-89  samples/vuln-groupware/BoardMapper.xml:12")
                .contains("CODE-001-1 (builtin:CODE-001) MyBatis ${} 사용")
                .contains("근거: 없음")
                .contains("소명 초안: 확인 필요");
    }

    @Test
    void 근거가_있으면_근거_없음을_출력하지_않고_축과_경로를_출력한다() {
        Evidence evidence = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 ${keyword}에 도달", MAPPER, ContextScope.LINE,
                List.of(new TraceStep(new FileLocation("BoardController.java", 30), "@RequestParam keyword"),
                        new TraceStep(new FileLocation("BoardMapper.xml", 12), "${keyword}")));
        Judgment judgment = new Judgment(ALERT, Disposition.CONFIRMED, Confidence.HIGH, List.of(evidence), "입증됨", null);

        String text = reporter.format(judgment);

        assertThat(text)
                .doesNotContain("근거: 없음")
                .contains("근거 (1):")
                .contains("① 입력 출처 | 위험 올림 | 강 | 해당 줄: 요청 파라미터 keyword가 ${keyword}에 도달")
                .contains("→ BoardController.java:30  @RequestParam keyword")
                .contains("→ BoardMapper.xml:12  ${keyword}");
    }

    @Test
    void 근거_줄에_범위와_관찰_위치를_출력한다() {
        Evidence evidence = new Evidence(Axis.CONTROL, Effect.LOWERS, Strength.STRONG,
                "nginx가 .zip 접근을 차단", new FileLocation("samples/vuln-groupware/nginx.conf", 18),
                ContextScope.DEPLOY, List.of());
        Judgment judgment = new Judgment(ALERT, Disposition.CONTROLLED_ELSEWHERE, Confidence.HIGH,
                List.of(evidence), "코드 밖에서 통제됨", null);

        String text = reporter.format(judgment);

        assertThat(text).contains(
                "- ⑥ 통제 위치 | 위험 내림 | 강 | 배포 환경: nginx가 .zip 접근을 차단  @ samples/vuln-groupware/nginx.conf:18");
    }

    @Test
    void 모듈이_있으면_첫_줄_위치_뒤에_출력한다() {
        Alert withModule = new Alert("CODE-001-1", "builtin:CODE-001", Category.SQLI, "CWE-89",
                MAPPER, "MyBatis ${} 사용", "board-web");
        Judgment judgment = new Judgment(withModule, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        String firstLine = reporter.format(judgment).lines().findFirst().orElseThrow();

        assertThat(firstLine).isEqualTo(
                "[NEEDS_REVIEW / LOW] SQLI CWE-89  samples/vuln-groupware/BoardMapper.xml:12  [모듈: board-web]");
    }

    @Test
    void 모듈이_null이면_모듈_표시를_하지_않는다() {
        Judgment judgment = new Judgment(ALERT, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        assertThat(reporter.format(judgment)).doesNotContain("[모듈:");
    }

    @Test
    void 정책_처분이면_처분_다음_줄에_정책_ID를_출력한다() {
        Judgment judgment = new Judgment(ALERT, Disposition.POLICY_EXEMPT, Confidence.HIGH, List.of(),
                "코드 품질 룰 일괄 처리", "POL-001");

        String text = reporter.format(judgment);

        assertThat(text).contains("  처분: 조직 정책으로 일괄 처리 (근거 기반 아님)\n  정책: POL-001\n");
    }

    @Test
    void 정책_처분이_아니면_정책_줄을_출력하지_않는다() {
        Judgment judgment = new Judgment(ALERT, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        assertThat(reporter.format(judgment)).doesNotContain("정책:");
    }

    @Test
    void CWE가_없으면_null을_출력하지_않는다() {
        Alert noCwe = new Alert("RUN-002-1", "builtin:RUN-002", Category.EXPOSURE, null,
                new UrlLocation("http://localhost:8080/login"), "로그인 실패 응답이 다름", null);
        Judgment judgment = new Judgment(noCwe, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        String text = reporter.format(judgment);

        assertThat(text).startsWith("[NEEDS_REVIEW / LOW] EXPOSURE  http://localhost:8080/login")
                .doesNotContain("null");
    }

    @Test
    void 마지막에_처분별_건수를_요약한다() {
        Judgment review = new Judgment(ALERT, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();

        reporter.report(List.of(review, review), new PrintStream(buffer, true, StandardCharsets.UTF_8));

        assertThat(buffer.toString(StandardCharsets.UTF_8).strip()).endsWith("경고 2건 - NEEDS_REVIEW 2");
    }

    @Test
    void 경고가_없으면_0건만_출력한다() {
        assertThat(reporter.summary(List.of())).isEqualTo("경고 0건");
    }

    @Test
    void 경고_줄에는_id의_규칙_부분만_보여_준다() {
        Alert detected = new Alert("CODE-001:samples/vuln-groupware/BoardMapper.xml:12:days", "builtin:CODE-001",
                Category.SQLI, "CWE-89", MAPPER, "MyBatis ${days}는 값을 SQL에 그대로 이어 붙인다", null);
        Judgment judgment = new Judgment(detected, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        String text = reporter.format(judgment);

        assertThat(text).contains("  경고: CODE-001 (builtin:CODE-001) MyBatis ${days}")
                .doesNotContain(":12:days");
    }

    @Test
    void 근거_위치가_경고_위치와_같으면_생략하고_다르면_보여_준다() {
        Evidence same = new Evidence(Axis.OWNERSHIP, Effect.RAISES, Strength.WEAK, "판단 대상인 자사 소스 (src/main/)",
                MAPPER, ContextScope.PROJECT_CONFIG, List.of());
        Evidence other = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG, "요청 파라미터 days",
                new FileLocation("BoardController.java", 28), ContextScope.CALLERS, List.of());
        Judgment judgment = new Judgment(ALERT, Disposition.CONFIRMED, Confidence.MEDIUM, List.of(other, same),
                "입증됨", null);

        String text = reporter.format(judgment);

        assertThat(text).contains("    - ⑤ 코드 소유 | 위험 올림 | 약 | 프로젝트 설정: 판단 대상인 자사 소스 (src/main/)\n")
                .contains("요청 파라미터 days  @ BoardController.java:28\n");
    }

    @Test
    void plain은_위치_규칙_메시지만_쓰고_요약은_개수만() {
        Alert withModule = new Alert("CODE-002:a/view.jsp:9:5", "builtin:CODE-002", Category.XSS, "CWE-79",
                new FileLocation("a/view.jsp", 9), "JSP가 ${param.title}를 이스케이프 없이 출력한다", "module-a");
        Evidence output = new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG, "HTML 본문",
                withModule.location(), ContextScope.LINE, List.of());
        Judgment judgment = new Judgment(withModule, Disposition.CONFIRMED, Confidence.MEDIUM, List.of(output),
                "소명", null);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        reporter.reportPlain(List.of(judgment), new PrintStream(bytes, true, StandardCharsets.UTF_8));

        String n = System.lineSeparator();
        assertThat(bytes.toString(StandardCharsets.UTF_8)).isEqualTo(
                "[CWE-79] XSS  a/view.jsp:9\n  CODE-002 JSP가 ${param.title}를 이스케이프 없이 출력한다\n" + n
                        + "경고 1건" + n);
    }

    @Test
    void 함정_plain은_CWE가_없어도_빈_대괄호를_쓰지_않고_모듈을_숨긴다() {
        Alert noCwe = new Alert("rule.x:a.jsp:3", "sarif:semgrep", Category.OTHER, null,
                new FileLocation("a.jsp", 3), "외부 경고", "module-a");

        assertThat(reporter.formatPlain(noCwe)).isEqualTo("OTHER  a.jsp:3\n  rule.x 외부 경고\n")
                .doesNotContain("[").doesNotContain("module-a");
    }
}
