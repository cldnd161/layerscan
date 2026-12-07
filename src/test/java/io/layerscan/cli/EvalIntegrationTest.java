package io.layerscan.cli;

import io.layerscan.index.DefaultProjectIndexer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * eval을 실제 색인(JavaParser)으로 돌린다 (12/4 P5-b). JavaParser 없이 도는 SampleEvalTest는 손 색인으로 같은 값을 본다.
 * README "Evaluation" 표의 출처다.
 */
class EvalIntegrationTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final Path TRUTH = ROOT.resolve("ground-truth.csv");

    private record Run(int code, String out) {
    }

    private static Run eval(Path deploy) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int code = new EvalRunner(ScanRunner.standard(new DefaultProjectIndexer())).eval(TRUTH,
                new ScanInputs(ROOT, deploy, deploy == null ? null : deploy.resolve("nginx.conf"), null, null), null,
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));
        return new Run(code, out.toString(StandardCharsets.UTF_8));
    }

    @Test
    void src만_7_7_일치() {
        Run run = eval(null);

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out())
                .contains("정답표: 28행 (평가 대상 9 · 이번 실행에서 보지 않음 3 · MVP 범위 밖 16)\n")
                .contains("판정 일치 7/7 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0\n")
                // 실제 색인에는 메서드 경계가 있으므로 "경계 정보 없음"이 나오지 않아야 한다
                .doesNotContain("경계 정보 없음");
    }

    @Test
    void legacy를_더하면_8_8_일치() {
        Run run = eval(ROOT.resolve("deploy/legacy"));

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out()).contains("정답표: 28행 (평가 대상 10 · 이번 실행에서 보지 않음 2 · MVP 범위 밖 16)\n")
                .contains("판정 일치 8/8 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0\n");
    }

    @Test
    void hardened를_더하면_9_9_일치() {
        Run run = eval(ROOT.resolve("deploy/hardened"));

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out()).contains("정답표: 28행 (평가 대상 11 · 이번 실행에서 보지 않음 1 · MVP 범위 밖 16)\n")
                .contains("판정 일치 9/9 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0\n");
    }
}
