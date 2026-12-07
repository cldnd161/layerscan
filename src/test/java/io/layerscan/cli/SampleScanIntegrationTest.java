package io.layerscan.cli;

import io.layerscan.index.DefaultProjectIndexer;
import io.layerscan.index.FilterIndex;
import io.layerscan.index.ProjectIndex;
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
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * P2-1·P2-2a 완료 기준: 샘플 앱 세트 1의 ${} 두 곳과 세트 2 JSP 세 곳이 정답표대로 판정된다 (JavaParser 필요).
 *
 * <p>module-a-mvc를 빌드한 적이 있으면 build/resources/main/mapper/에 Mapper XML 복사본이 있어 경고가 더 나온다.
 * 그 경고들은 ⑤ 코드 소유로 NOT_OWN_CODE여야 한다.</p>
 */
class SampleScanIntegrationTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final String BOARD = "module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/";
    private static final String MAPPER_XML = "module-a-mvc/src/main/resources/mapper/BoardMapper.xml";
    private static final String VIEW_JSP = "module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp";
    private static final String PRINT_JSP = "module-a-mvc/src/main/webapp/WEB-INF/views/notice/print.jsp";
    private static final String AUTH_PREVIEW =
            "module-b-auth/src/main/java/io/layerscan/sample/auth/AuthPreviewController.java";

    private static Evidence input(Judgment judgment) {
        return judgment.evidences().stream().filter(e -> e.axis() == Axis.INPUT_SOURCE).findFirst().orElseThrow();
    }

    private static Judgment at(List<Judgment> judgments, int line) {
        return judgments.stream()
                .filter(j -> j.alert().location().equals(new FileLocation(MAPPER_XML, line)))
                .findFirst().orElseThrow();
    }

    @Test
    void 세트1의_두_달러_치환이_정답표대로_판정된다() throws IOException {
        ProjectIndex index = new DefaultProjectIndexer().index(ROOT);
        List<Judgment> judgments = ScanRunner.standard(root -> index).judge(index);

        // CODE-001 2건 + CODE-002 JSP 3건 (세트 2 view.jsp 9·16행, print.jsp 10행)
        // + P2-2b-B부터 CODE-002 @ResponseBody 2건 (세트 8 두 preview)
        List<Judgment> own = judgments.stream().filter(j -> j.disposition() != Disposition.NOT_OWN_CODE).toList();
        assertThat(own).hasSize(7);
        assertThat(judgments).filteredOn(j -> j.disposition() == Disposition.NOT_OWN_CODE)
                .allMatch(j -> j.alert().location().display().contains("/build/"));
        assertThat(own).filteredOn(j -> j.alert().category() == Category.XSS)
                .extracting(j -> j.alert().location().display(), Judgment::disposition, Judgment::confidence)
                .containsExactly(
                        tuple(PRINT_JSP + ":10", Disposition.CONFIRMED, Confidence.MEDIUM),
                        tuple(VIEW_JSP + ":9", Disposition.CONFIRMED, Confidence.MEDIUM),
                        tuple(VIEW_JSP + ":16", Disposition.CONFIRMED, Confidence.MEDIUM),
                        tuple(BOARD + "BoardController.java:37", Disposition.LIKELY_FALSE_POSITIVE, Confidence.MEDIUM),
                        tuple(AUTH_PREVIEW + ":16", Disposition.CONFIRMED, Confidence.MEDIUM));
        // VO를 반환하는 @ResponseBody(NoticeController.apiView)에는 경고가 없다
        assertThat(judgments).noneMatch(j -> j.alert().location().display().endsWith("NoticeController.java:38"));

        Judgment days = at(own, 15);
        assertThat(days.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(days.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(days.alert().module()).isEqualTo("module-a-mvc");
        Evidence daysInput = input(days);
        assertThat(daysInput.effect()).isEqualTo(Effect.RAISES);
        assertThat(daysInput.strength()).isEqualTo(Strength.STRONG);
        assertThat(daysInput.scope()).isEqualTo(ContextScope.CALLERS);
        assertThat(daysInput.location()).isEqualTo(new FileLocation(BOARD + "BoardController.java", 28));
        List<FileLocation> trace = daysInput.trace().stream().map(t -> (FileLocation) t.location()).toList();
        assertThat(trace).hasSize(4);
        assertThat(trace.get(0)).isEqualTo(new FileLocation(MAPPER_XML, 15));
        assertThat(trace.get(1).path()).isEqualTo(BOARD + "BoardMapper.java");
        assertThat(trace.get(2)).isEqualTo(new FileLocation(BOARD + "BoardService.java", 32));
        assertThat(trace.get(3)).isEqualTo(new FileLocation(BOARD + "BoardController.java", 30));

        Judgment sort = at(own, 8);
        assertThat(sort.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(sort.confidence()).isEqualTo(Confidence.HIGH);
        assertThat(sort.alert().module()).isEqualTo("module-a-mvc");
        Evidence sortInput = input(sort);
        assertThat(sortInput.effect()).isEqualTo(Effect.LOWERS);
        assertThat(sortInput.strength()).isEqualTo(Strength.STRONG);
        assertThat(sortInput.scope()).isEqualTo(ContextScope.FILE);
        assertThat(sortInput.location()).isEqualTo(new FileLocation(BOARD + "BoardService.java", 24));
        TraceStep lastStep = sortInput.trace().get(sortInput.trace().size() - 1);
        assertThat(lastStep.note()).contains("[1단계] BoardService.getBoardList");
        assertThat(lastStep.location()).isEqualTo(new FileLocation(BOARD + "BoardService.java", 25));
    }

    @Test
    void scan_명령은_CONFIRMED가_있어_종료코드_1() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        int code = ScanRunner.standard(new DefaultProjectIndexer()).scan(
                new ScanInputs(ROOT, null, null, null, null),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));

        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(out.toString(StandardCharsets.UTF_8))
                .contains("[CONFIRMED / MEDIUM] SQLI CWE-89  " + MAPPER_XML + ":15")
                .contains("[CONFIRMED / MEDIUM] XSS CWE-79  " + VIEW_JSP + ":9")
                .contains("[CONFIRMED / MEDIUM] XSS CWE-79  " + VIEW_JSP + ":16")
                .contains("[CONFIRMED / MEDIUM] XSS CWE-79  " + PRINT_JSP + ":10")
                .contains("[LIKELY_FALSE_POSITIVE / MEDIUM] XSS CWE-79  " + BOARD + "BoardController.java:37")
                .contains("[CONFIRMED / MEDIUM] XSS CWE-79  " + AUTH_PREVIEW + ":16");
        String[] lines = out.toString(StandardCharsets.UTF_8).strip().split("\\R");
        assertThat(lines[lines.length - 1]).isEqualTo("경고 7건 - CONFIRMED 5, LIKELY_FALSE_POSITIVE 2");
        // --deploy가 없으면 DEP 경고도 배포 요약 줄도 없다 (P3)
        assertThat(out.toString(StandardCharsets.UTF_8)).doesNotContain("ARTIFACT").doesNotContain("배포:");
    }

    /** P3 세트 5: 기존 7건 + legacy 백업 zip (CONFIRMED). */
    @Test
    void deploy_legacy를_더하면_8건이고_백업_zip은_CONFIRMED() {
        Path legacy = ROOT.resolve("deploy/legacy");
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        int code = ScanRunner.standard(new DefaultProjectIndexer()).scan(
                new ScanInputs(ROOT, legacy, legacy.resolve("nginx.conf"), null, null),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(text)
                .contains("[CONFIRMED / MEDIUM] ARTIFACT CWE-530  deploy/legacy/static/backup_20240115.zip\n")
                .doesNotContain("old-lib.js").doesNotContain("app.js  ");
        String[] lines = text.strip().split("\\R");
        assertThat(lines[lines.length - 1]).isEqualTo("경고 8건 - CONFIRMED 6, LIKELY_FALSE_POSITIVE 2");
    }

    /** P3 세트 5: 기존 7건 + hardened 백업 zip (CONTROLLED_ELSEWHERE) + app.js.gz (LIKELY_FALSE_POSITIVE). */
    @Test
    void deploy_hardened를_더하면_9건이고_zip은_CONTROLLED_ELSEWHERE_gz는_LIKELY_FALSE_POSITIVE() {
        Path hardened = ROOT.resolve("deploy/hardened");
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        int code = ScanRunner.standard(new DefaultProjectIndexer()).scan(
                new ScanInputs(ROOT, hardened, hardened.resolve("nginx.conf"), null, null),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(text)
                .contains("[CONTROLLED_ELSEWHERE / MEDIUM] ARTIFACT CWE-530  deploy/hardened/static/backup_20240115.zip\n")
                .contains("[LIKELY_FALSE_POSITIVE / HIGH] ARTIFACT CWE-530  deploy/hardened/static/js/app.js.gz\n");
        String[] lines = text.strip().split("\\R");
        assertThat(lines[lines.length - 1])
                .isEqualTo("경고 9건 - CONFIRMED 5, LIKELY_FALSE_POSITIVE 3, CONTROLLED_ELSEWHERE 1");
    }

    /** P5-a: --plain은 같은 7건을 같은 순서로 목록만 보이고 종료 코드는 그대로 1. */
    @Test
    void plain은_7건_목록만_보이고_판정_단어가_없으며_종료코드_1() {
        ByteArrayOutputStream full = new ByteArrayOutputStream();
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        ScanInputs inputs = new ScanInputs(ROOT, null, null, null, null);

        ScanRunner.standard(new DefaultProjectIndexer()).scan(inputs,
                new PrintStream(full, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));
        int code = ScanRunner.standard(new DefaultProjectIndexer()).scan(inputs,
                new OutputOptions(OutputOptions.Format.CONSOLE, true, null),
                new PrintStream(plain, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));

        String text = plain.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        // 근거 리포트 머리 줄 "[처분 / 확신도] 카테고리 CWE  위치"와 plain 머리 줄 "[CWE] 카테고리  위치"의 위치 순서가 같다
        List<String> fullLocations = full.toString(StandardCharsets.UTF_8).lines()
                .filter(l -> l.matches("^\\[[A-Z_]+ / [A-Z]+] .*")).map(l -> l.split("  ")[1]).toList();
        List<String> plainLocations = text.lines().filter(l -> l.matches("^\\[CWE-\\d+] .*"))
                .map(l -> l.split("  ")[1]).toList();
        assertThat(fullLocations).hasSize(7);
        assertThat(plainLocations).containsExactlyElementsOf(fullLocations);
        assertThat(text).contains("[CWE-79] XSS  " + VIEW_JSP + ":9\n  CODE-002 ")
                .doesNotContain("처분").doesNotContain("근거").doesNotContain("소명")
                .doesNotContain("CONFIRMED").doesNotContain("MEDIUM").doesNotContain("모듈");
        String[] lines = text.strip().split("\\R");
        assertThat(lines[lines.length - 1]).isEqualTo("경고 7건");
    }

    /** P5-a: SARIF는 legacy까지 8건, 근거 위치 정리 뒤 nginx 위치는 근거 줄에 한 번만. */
    @Test
    void SARIF는_legacy까지_result_8개이고_근거_리포트에는_nginx_위치가_근거_줄에_한_번만() {
        Path legacy = ROOT.resolve("deploy/legacy");
        ScanInputs inputs = new ScanInputs(ROOT, legacy, legacy.resolve("nginx.conf"), null, null);
        ByteArrayOutputStream sarif = new ByteArrayOutputStream();
        ByteArrayOutputStream full = new ByteArrayOutputStream();

        int code = ScanRunner.standard(new DefaultProjectIndexer()).scan(inputs,
                new OutputOptions(OutputOptions.Format.SARIF, false, null),
                new PrintStream(sarif, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));
        ScanRunner.standard(new DefaultProjectIndexer()).scan(inputs,
                new PrintStream(full, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));

        String json = sarif.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(json.split("\"ruleId\": ", -1)).hasSize(9);
        assertThat(json.split("\"level\": \"error\"", -1)).hasSize(7);     // CONFIRMED 6
        assertThat(json.split("\"level\": \"note\"", -1)).hasSize(3);      // LIKELY_FALSE_POSITIVE 2
        assertThat(json).contains("\"uri\": \"deploy/legacy/static/backup_20240115.zip\"")
                .contains("\"ruleId\": \"DEP-001\"");
        String text = full.toString(StandardCharsets.UTF_8);
        assertThat(text).doesNotContain("@ nginx.conf:")
                .contains("서빙 (location /static/ { root /usr/share/nginx/html; })  @ deploy/legacy/nginx.conf:16\n")
                .contains("(deploy/legacy/nginx.conf:16). 외부에서 내려받을 수 있다.");
    }

    /**
     * P2-2b-A·B: ③ 중간 방어. 실제 색인(web.xml + 실제 BootFilterScanner로 읽은 WebConfig.java)과
     * 내장 탐지기가 만든 세트 8 경고로 확인한다.
     */
    @Test
    void 중간_방어_근거가_붙고_세트8은_모듈별_필터_등록에_따라_판정이_갈린다() throws IOException {
        ProjectIndex index = new DefaultProjectIndexer().index(ROOT);

        // 모듈 B의 FilterRegistrationBean: 로깅 필터만 /*에 등록 (BootFilterScanner가 실제로 읽음)
        assertThat(index.filters().inModule("module-b-auth"))
                .extracting(FilterIndex.RegisteredFilter::simpleClassName, FilterIndex.RegisteredFilter::urlPatterns)
                .containsExactly(tuple("RequestLoggingFilter", List.of("/*")));

        // 기존 판정은 그대로: JSP 경고 3건은 ③ UNKNOWN / WEAK가 붙어도 CONFIRMED, SQLI에는 ③이 없다
        List<Judgment> judgments = ScanRunner.standard(root -> index).judge(index);
        assertThat(judgments).filteredOn(j -> j.alert().category() == Category.XSS
                        && j.disposition() != Disposition.NOT_OWN_CODE
                        && j.alert().location().display().contains(".jsp:"))
                .hasSize(3)
                .allSatisfy(j -> {
                    assertThat(j.disposition()).isEqualTo(Disposition.CONFIRMED);
                    assertThat(j.evidences()).filteredOn(e -> e.axis() == Axis.DEFENSE)
                            .singleElement().extracting(Evidence::effect).isEqualTo(Effect.UNKNOWN);
                });
        assertThat(judgments).filteredOn(j -> j.alert().category() == Category.SQLI)
                .allSatisfy(j -> assertThat(j.evidences()).noneMatch(e -> e.axis() == Axis.DEFENSE));

        // 세트 8: 내장 탐지기(CODE-002 @ResponseBody)가 만든 실제 경고
        Judgment a = at(judgments, new FileLocation(BOARD + "BoardController.java", 37));
        assertThat(a.alert().source()).isEqualTo("builtin:CODE-002");
        assertThat(axis(a, Axis.INPUT_SOURCE).summary()).isEqualTo("요청 값 name");
        assertThat(axis(a, Axis.OUTPUT_CONTEXT).summary()).isEqualTo("HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력");
        assertThat(axis(a, Axis.DEFENSE).effect()).isEqualTo(Effect.LOWERS);
        assertThat(axis(a, Axis.DEFENSE).strength()).isEqualTo(Strength.STRONG);
        assertThat(a.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(a.confidence()).isEqualTo(Confidence.MEDIUM);

        Judgment b = at(judgments, new FileLocation(AUTH_PREVIEW, 16));
        assertThat(axis(b, Axis.DEFENSE).effect()).isEqualTo(Effect.RAISES);
        assertThat(axis(b, Axis.DEFENSE).strength()).isEqualTo(Strength.WEAK);
        assertThat(b.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(b.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(b.rationale())
                .isEqualTo("요청 값 name가 HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력. 중간 방어: ③ 근거 참고.");
    }

    private static Judgment at(List<Judgment> judgments, FileLocation location) {
        return judgments.stream().filter(j -> j.alert().location().equals(location)).findFirst().orElseThrow();
    }

    private static Evidence axis(Judgment judgment, Axis axis) {
        return judgment.evidences().stream().filter(e -> e.axis() == axis).findFirst().orElseThrow();
    }
}
