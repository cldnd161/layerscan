package io.layerscan.cli;

import io.layerscan.model.Alert;
import io.layerscan.model.Disposition;
import io.layerscan.model.Judgment;
import io.layerscan.report.ConsoleReporter;
import io.layerscan.triage.TriageEngine;

import java.io.PrintStream;
import java.util.List;

/**
 * scan 명령의 실제 흐름: 경고 → 판단 → 출력 → 종료 코드.
 * picocli와 분리해 두어 CLI 없이도 테스트할 수 있다.
 */
public final class ScanRunner {

    /** CONFIRMED 없음 */
    public static final int EXIT_OK = 0;
    /** CONFIRMED 있음 */
    public static final int EXIT_CONFIRMED = 1;
    /** 실행 오류 또는 입력 없음 */
    public static final int EXIT_ERROR = 2;

    private final TriageEngine engine;
    private final ConsoleReporter reporter;

    public ScanRunner(TriageEngine engine, ConsoleReporter reporter) {
        this.engine = engine;
        this.reporter = reporter;
    }

    /**
     * @param alerts 모은 경고. P0에는 탐지기·SARIF 가져오기가 없어 호출하는 쪽이 넘긴다.
     */
    public int run(ScanInputs inputs, List<Alert> alerts, PrintStream out, PrintStream err) {
        if (inputs.isEmpty()) {
            err.println("입력이 없다. --src, --deploy, --nginx, --target, --import 중 하나 이상을 지정해야 한다.");
            return EXIT_ERROR;
        }
        List<Judgment> judgments = alerts.stream().map(engine::triage).toList();
        reporter.report(judgments, out);
        return exitCodeFor(judgments);
    }

    static int exitCodeFor(List<Judgment> judgments) {
        boolean confirmed = judgments.stream()
                .anyMatch(j -> j.disposition() == Disposition.CONFIRMED);
        return confirmed ? EXIT_CONFIRMED : EXIT_OK;
    }
}
