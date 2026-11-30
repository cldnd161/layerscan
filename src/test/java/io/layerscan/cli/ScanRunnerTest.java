package io.layerscan.cli;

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
import io.layerscan.report.ConsoleReporter;
import io.layerscan.triage.TriageEngine;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ScanRunnerTest {

    private static final Location MAPPER = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);
    private static final Alert FAKE_ALERT = new Alert("CODE-001-1", "builtin:CODE-001", Category.SQLI, "CWE-89",
            MAPPER, "MyBatis ${} 사용", null);
    private static final ScanInputs SRC_ONLY = new ScanInputs(Path.of("samples/vuln-groupware"), null, null, null, null);

    private final ScanRunner runner = new ScanRunner(new TriageEngine(), new ConsoleReporter());
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(ScanInputs inputs, List<Alert> alerts) {
        return runner.run(inputs, alerts,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    @Test
    void 입력이_하나도_없으면_종료코드_2() {
        int code = run(new ScanInputs(null, null, null, null, null), List.of(FAKE_ALERT));

        assertThat(code).isEqualTo(ScanRunner.EXIT_ERROR);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("입력이 없다");
        assertThat(out.size()).isZero();
    }

    @Test
    void 가짜_경고_하나는_근거_없이_NEEDS_REVIEW로_출력되고_종료코드_0() {
        int code = run(SRC_ONLY, List.of(FAKE_ALERT));

        assertThat(code).isEqualTo(ScanRunner.EXIT_OK);
        assertThat(out.toString(StandardCharsets.UTF_8))
                .contains("[NEEDS_REVIEW / LOW] SQLI CWE-89")
                .contains("근거: 없음")
                .contains("경고 1건 - NEEDS_REVIEW 1");
    }

    @Test
    void 입력은_있는데_경고가_0건이면_오류가_아니다() {
        int code = run(new ScanInputs(null, null, null, "http://localhost:8080", null), List.of());

        assertThat(code).isEqualTo(ScanRunner.EXIT_OK);
        assertThat(err.size()).isZero();
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("경고 0건");
    }

    @Test
    void CONFIRMED가_하나라도_있으면_종료코드_1() {
        Evidence evidence = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 ${keyword}에 도달", MAPPER, ContextScope.LINE, List.of());
        Judgment confirmed = new Judgment(FAKE_ALERT, Disposition.CONFIRMED, Confidence.HIGH, List.of(evidence), "입증됨", null);
        Judgment review = new Judgment(FAKE_ALERT, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "확인 필요", null);

        assertThat(ScanRunner.exitCodeFor(List.of(review, confirmed))).isEqualTo(ScanRunner.EXIT_CONFIRMED);
    }

    @Test
    void CONFIRMED가_없으면_LIKELY_FALSE_POSITIVE가_있어도_종료코드_0() {
        Evidence evidence = new Evidence(Axis.INPUT_SOURCE, Effect.LOWERS, Strength.STRONG,
                "${sortColumn} 값이 enum 화이트리스트로만 매핑됨", MAPPER, ContextScope.FILE, List.of());
        Judgment fp = new Judgment(FAKE_ALERT, Disposition.LIKELY_FALSE_POSITIVE, Confidence.HIGH, List.of(evidence), "오탐", null);

        assertThat(ScanRunner.exitCodeFor(List.of(fp))).isEqualTo(ScanRunner.EXIT_OK);
    }
}
