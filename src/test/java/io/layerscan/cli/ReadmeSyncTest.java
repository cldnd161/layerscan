package io.layerscan.cli;

import io.layerscan.eval.Evaluator;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * README가 실제 출력과 어긋나지 않는지 본다 (12/4 P5-b). 소스 색인은 {@link SampleFullIndex}.
 * 집에서는 실제 JavaParser 색인으로 같은 결과가 나와야 한다 (EvalIntegrationTest).
 */
class ReadmeSyncTest {

    private static final Path README = Path.of("README.md");
    private static final Path ROOT = SampleFullIndex.ROOT;

    private static String readme() throws Exception {
        return Files.readString(README, StandardCharsets.UTF_8);
    }

    private static String run(boolean eval, Path deploy) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(out, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
        ScanInputs inputs = new ScanInputs(ROOT, deploy, deploy == null ? null : deploy.resolve("nginx.conf"), null, null);
        ScanRunner runner = ScanRunner.standard(SampleFullIndex.indexer());
        if (eval) {
            new EvalRunner(runner).eval(ROOT.resolve("ground-truth.csv"), inputs, null, ps, err);
        } else {
            runner.scan(inputs, ps, err);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void 예시_출력의_줄은_모두_실제_scan_출력에_그대로_있다() throws Exception {
        String text = readme();
        int start = text.indexOf("## Example output");
        int open = text.indexOf("```\n", start) + 4;
        int close = text.indexOf("```", open);
        List<String> lines = new ArrayList<>(text.substring(open, close).lines().filter(l -> !l.isBlank()).toList());
        String scan = run(false, null);

        assertThat(lines).hasSizeGreaterThan(10);
        assertThat(scan.lines().toList()).containsAll(lines);
    }

    @Test
    void 평가_표의_숫자는_eval_세_번의_결과와_같다() throws Exception {
        String text = readme();
        record Expect(Path deploy, String row, String evalLine) {
        }
        List<Expect> runs = List.of(
                new Expect(null, "| `--src` | 9 | 3 | 16 | **7/7** | 0 | 0 | 0 | 2 | 0 |",
                        "판정 일치 7/7 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0"),
                new Expect(ROOT.resolve("deploy/legacy"), "| `--src` + `deploy/legacy` | 10 | 2 | 16 | **8/8** | 0 | 0 | 0 | 2 | 0 |",
                        "판정 일치 8/8 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0"),
                new Expect(ROOT.resolve("deploy/hardened"), "| `--src` + `deploy/hardened` | 11 | 1 | 16 | **9/9** | 0 | 0 | 0 | 2 | 0 |",
                        "판정 일치 9/9 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0"));
        for (Expect e : runs) {
            String[] cells = e.row().split("\\|");
            String out = run(true, e.deploy());
            assertThat(text).contains(e.row());
            assertThat(out).contains("정답표: 28행 (평가 대상 " + cells[2].strip() + " · 이번 실행에서 보지 않음 "
                    + cells[3].strip() + " · MVP 범위 밖 " + cells[4].strip() + ")\n").contains(e.evalLine() + "\n");
        }
        assertThat(text).contains("Out of MVP scope (16 of 28 rows)");
    }

    @Test
    void MVP_규칙과_원칙_문장과_샘플_경고가_있다() throws Exception {
        String text = readme();

        for (String rule : Evaluator.MVP_RULES) {
            assertThat(text).contains("| `" + rule + "` |");
        }
        assertThat(text).contains("When evidence is missing, layerscan says `NEEDS_REVIEW` instead of guessing.")
                .contains("Do not deploy it.")
                .contains("## License")
                .doesNotContain("\r");
    }
}
