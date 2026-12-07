package io.layerscan.cli;

import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 출력 형식 (12/3 P5-a): 세트 1·8 7건(SampleSet8ScanTest 색인, JDK만)으로 근거 리포트·{@code --plain}·SARIF·{@code --output}을 비교한다.
 * 실제 JavaParser 색인으로 보는 확인은 SampleScanIntegrationTest·LayerscanCliTest(JavaParser 필요)에서 한다.
 */
class SampleOutputFormatTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final ScanInputs SRC = new ScanInputs(ROOT, null, null, null, null);
    private static final Pattern FULL_HEAD = Pattern.compile("^\\[[A-Z_]+ / [A-Z]+] ([A-Z_]+) (CWE-\\d+)  (\\S+)");
    private static final Pattern PLAIN_HEAD = Pattern.compile("^\\[(CWE-\\d+)] ([A-Z_]+)  (\\S+)$");

    private record Run(int code, String out, String err, byte[] outBytes) {
    }

    private static Run run(OutputOptions options) throws Exception {
        ProjectIndex index = SampleSet8ScanTest.index();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = ScanRunner.standard(root -> index).scan(SRC, options,
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8),
                out.toByteArray());
    }

    /** 경고 머리 줄에서 "CWE 카테고리 위치"만 뽑는다. */
    private static List<String> heads(String text, Pattern pattern, int cwe, int category, int location) {
        return text.lines().map(pattern::matcher).filter(Matcher::find)
                .map(m -> m.group(cwe) + " " + m.group(category) + " " + m.group(location)).toList();
    }

    private static List<String> lines(String text) {
        return text.lines().toList();
    }

    @Test
    void plain_콘솔은_근거_리포트와_같은_경고를_같은_순서로_보이고_요약은_개수만() throws Exception {
        Run full = run(OutputOptions.DEFAULT);
        Run plain = run(new OutputOptions(OutputOptions.Format.CONSOLE, true, null));

        List<String> fullHeads = heads(full.out(), FULL_HEAD, 2, 1, 3);
        assertThat(fullHeads).hasSize(7);
        assertThat(heads(plain.out(), PLAIN_HEAD, 1, 2, 3)).containsExactlyElementsOf(fullHeads);
        assertThat(lines(plain.out())).last().isEqualTo("경고 7건");
        assertThat(lines(plain.out())).first().asString().startsWith("색인: Java 0개");   // 색인 요약 줄은 남는다
        assertThat(plain.out()).contains("[CWE-79] XSS  module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp:9\n"
                + "  CODE-002 JSP가 ${param.title}를 이스케이프 없이 출력한다");
        // 종료 코드는 --plain이어도 그대로 (CONFIRMED 있음)
        assertThat(full.code()).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(plain.code()).isEqualTo(ScanRunner.EXIT_CONFIRMED);
    }

    @Test
    void 함정_plain_콘솔에는_판정_단어가_하나도_없다() throws Exception {
        String text = run(new OutputOptions(OutputOptions.Format.CONSOLE, true, null)).out();

        assertThat(text).doesNotContain("처분").doesNotContain("근거").doesNotContain("소명")
                .doesNotContain("확신").doesNotContain("모듈").doesNotContain("module-b-auth]")
                .doesNotContain(" / ").doesNotContain("→").doesNotContain(" @ ");
        for (Disposition d : Disposition.values()) {
            assertThat(text).doesNotContain(d.name()).doesNotContain(d.label());
        }
        for (Confidence c : Confidence.values()) {
            assertThat(text).doesNotContain(c.name());
        }
    }

    @Test
    void SARIF는_result_7개이고_표준_출력은_JSON만_요약_줄은_표준_오류() throws Exception {
        Run sarif = run(new OutputOptions(OutputOptions.Format.SARIF, false, null));

        assertThat(sarif.code()).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(sarif.out()).startsWith("{\n").endsWith("}\n").doesNotContain("\r").doesNotContain("색인:");
        assertThat(sarif.err()).startsWith("색인: Java 0개");
        assertThat(count(sarif.out(), "\"ruleId\": ")).isEqualTo(7);
        assertThat(count(sarif.out(), "\"id\": \"CODE-001\"")).isEqualTo(1);
        assertThat(count(sarif.out(), "\"id\": \"CODE-002\"")).isEqualTo(1);
        // level은 판단 순서대로 처분에서 나온다 (CONFIRMED → error, NEEDS_REVIEW → warning, 그 밖 → note)
        ProjectIndex index = SampleSet8ScanTest.index();
        List<String> expectedLevels = ScanRunner.standard(root -> index).judge(index).stream()
                .map(j -> switch (j.disposition()) {
                    case CONFIRMED -> "error";
                    case NEEDS_REVIEW -> "warning";
                    default -> "note";
                }).toList();
        assertThat(expectedLevels).contains("error", "note");
        assertThat(sarif.out().lines().map(String::strip).filter(l -> l.startsWith("\"level\": "))
                .map(l -> l.substring(10, l.length() - 2)).toList()).containsExactlyElementsOf(expectedLevels);
        assertThat(sarif.out()).contains("\"uri\": \"module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp\"")
                .contains("\"startLine\": 9");
        // 결과 순서는 콘솔과 같다
        List<String> uris = sarif.out().lines().map(String::strip).filter(l -> l.startsWith("\"uri\": "))
                .map(l -> l.substring(8, l.length() - 1)).toList();
        List<String> consolePaths = heads(run(OutputOptions.DEFAULT).out(), FULL_HEAD, 2, 1, 3).stream()
                .map(h -> h.substring(h.lastIndexOf(' ') + 1).replaceFirst(":\\d+$", "")).toList();
        assertThat(uris).containsExactlyElementsOf(consolePaths);
    }

    @Test
    void 함정_SARIF는_두_번_돌려도_바이트가_같고_절대_경로가_없다() throws Exception {
        OutputOptions options = new OutputOptions(OutputOptions.Format.SARIF, false, null);
        Run first = run(options);
        Run second = run(options);

        assertThat(second.outBytes()).isEqualTo(first.outBytes());
        String abs = Path.of("").toAbsolutePath().toString();
        assertThat(first.out()).doesNotContain(abs).doesNotContain(abs.replace('\\', '/'))
                .doesNotContain("file:").doesNotContain(":\\\\").doesNotContainPattern("\"[A-Za-z]:/");
    }

    @Test
    void plain_SARIF는_판정_속성과_모듈이_없고_level은_모두_warning() throws Exception {
        Run full = run(new OutputOptions(OutputOptions.Format.SARIF, false, null));
        Run plain = run(new OutputOptions(OutputOptions.Format.SARIF, true, null));

        // 근거 리포트 SARIF에는 모듈이 있다 (세트 8은 모듈에 따라 판정이 갈림)
        assertThat(full.out()).contains("\"layerscan/module\": \"module-a-mvc\"")
                .contains("\"layerscan/module\": \"module-b-auth\"");
        // 경로(uri)에 모듈 폴더 이름이 들어가는 것은 위치 정보라 그대로 둔다. 속성만 없어야 한다
        assertThat(plain.out()).doesNotContain("layerscan/module")
                .doesNotContain("layerscan/disposition").doesNotContain("layerscan/confidence")
                .doesNotContain("layerscan/rationale").doesNotContain("layerscan/evidence")
                .doesNotContain("\"level\": \"error\"").doesNotContain("\"level\": \"note\"");
        assertThat(count(plain.out(), "\"level\": \"warning\"")).isEqualTo(7);
        // 경고 id는 판정 정보가 없어 --plain에도 있다 (12/4 P5-b)
        assertThat(count(plain.out(), "\"layerscan/alertId\": ")).isEqualTo(7);
        assertThat(count(full.out(), "\"layerscan/alertId\": ")).isEqualTo(7);
        assertThat(plain.code()).isEqualTo(ScanRunner.EXIT_CONFIRMED);
    }

    @Test
    void output이_있으면_UTF8_파일에_표준_출력과_같은_내용을_쓴다() throws Exception {
        Path dir = Files.createTempDirectory("layerscan-out");
        try {
            Path sarifFile = dir.resolve("sub/layerscan.sarif");    // 없는 상위 폴더는 만든다
            Run sarif = run(new OutputOptions(OutputOptions.Format.SARIF, false, sarifFile));
            assertThat(sarif.code()).isEqualTo(ScanRunner.EXIT_CONFIRMED);
            assertThat(Files.readAllBytes(sarifFile))
                    .isEqualTo(run(new OutputOptions(OutputOptions.Format.SARIF, false, null)).outBytes());
            assertThat(sarif.out()).startsWith("색인: Java 0개").endsWith("결과 저장: " + sarifFile + "\n")
                    .doesNotContain("\r");
            assertThat(sarif.err()).isEmpty();

            Path textFile = dir.resolve("report.txt");
            Run console = run(new OutputOptions(OutputOptions.Format.CONSOLE, true, textFile));
            assertThat(console.code()).isEqualTo(ScanRunner.EXIT_CONFIRMED);
            assertThat(Files.readAllBytes(textFile))
                    .isEqualTo(run(new OutputOptions(OutputOptions.Format.CONSOLE, true, null)).outBytes());
            assertThat(console.out()).isEqualTo("결과 저장: " + textFile + "\n");
            // 줄 끝은 OS와 상관없이 '\n' (12/4 P5-b): 파일에도 '\r'이 없다
            assertThat(Files.readString(textFile, StandardCharsets.UTF_8)).doesNotContain("\r").endsWith("경고 7건\n");
        } finally {
            deleteTree(dir);
        }
    }

    @Test
    void 함정_output이_폴더면_종료_코드_2이고_아무것도_쓰지_않는다() throws Exception {
        Path dir = Files.createTempDirectory("layerscan-out");
        try {
            Run run = run(new OutputOptions(OutputOptions.Format.SARIF, false, dir));
            assertThat(run.code()).isEqualTo(ScanRunner.EXIT_ERROR);
            assertThat(run.out()).isEmpty();
            assertThat(run.err()).contains("--output은 파일이어야 한다");
            try (var files = Files.list(dir)) {
                assertThat(files).isEmpty();
            }
        } finally {
            deleteTree(dir);
        }
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + 1)) {
            n++;
        }
        return n;
    }

    private static void deleteTree(Path dir) throws IOException {
        try (var paths = Files.walk(dir)) {
            for (Path p : paths.sorted((a, b) -> b.getNameCount() - a.getNameCount()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
