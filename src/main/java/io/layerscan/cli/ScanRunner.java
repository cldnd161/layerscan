package io.layerscan.cli;

import io.layerscan.detect.Detector;
import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.detect.code.SqlDollarDetector;
import io.layerscan.evidence.DefenseCollector;
import io.layerscan.evidence.EvidenceCollector;
import io.layerscan.evidence.InputSourceCollector;
import io.layerscan.evidence.OutputContextCollector;
import io.layerscan.evidence.OwnershipCollector;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.ProjectIndexer;
import io.layerscan.index.SourceIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;
import io.layerscan.model.Judgment;
import io.layerscan.report.ConsoleReporter;
import io.layerscan.triage.TriageEngine;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

/**
 * scan 명령의 실제 흐름: 색인 → 탐지기 → 수집기 → 판단 → 출력 → 종료 코드.
 * picocli와 분리해 두어 CLI 없이도 테스트할 수 있다. 색인 구현(JavaParser)은 {@link ProjectIndexer}로 주입받는다.
 */
public final class ScanRunner {

    /** CONFIRMED 없음 */
    public static final int EXIT_OK = 0;
    /** CONFIRMED 있음 */
    public static final int EXIT_CONFIRMED = 1;
    /** 실행 오류 또는 입력 없음 */
    public static final int EXIT_ERROR = 2;

    private static final String NO_INPUT =
            "입력이 없다. --src, --deploy, --nginx, --target, --import 중 하나 이상을 지정해야 한다.";

    private final TriageEngine engine;
    private final ConsoleReporter reporter;
    private final ProjectIndexer indexer;
    private final List<Detector> detectors;
    private final List<EvidenceCollector> collectors;

    /** 경고를 직접 넣는 용도 (테스트 등). {@link #scan}은 쓸 수 없다. */
    public ScanRunner(TriageEngine engine, ConsoleReporter reporter) {
        this(engine, reporter, null, List.of(), List.of());
    }

    public ScanRunner(TriageEngine engine, ConsoleReporter reporter, ProjectIndexer indexer,
                      List<Detector> detectors, List<EvidenceCollector> collectors) {
        this.engine = engine;
        this.reporter = reporter;
        this.indexer = indexer;
        this.detectors = List.copyOf(detectors);
        this.collectors = List.copyOf(collectors);
    }

    /** 기본 구성: CODE-001·CODE-002(JSP·@ResponseBody) 탐지기, ① 입력 출처·② 출력 맥락·③ 중간 방어·⑤ 코드 소유 수집기. */
    public static ScanRunner standard(ProjectIndexer indexer) {
        return new ScanRunner(new TriageEngine(), new ConsoleReporter(), indexer,
                List.of(new SqlDollarDetector(), new JspOutputDetector(), new ResponseBodyOutputDetector()),
                List.of(new InputSourceCollector(), new OutputContextCollector(), DefenseCollector.standard(),
                        new OwnershipCollector()));
    }

    /**
     * 경고를 직접 넣어 판단한다. 근거는 수집하지 않는다.
     *
     * @param alerts 판단할 경고
     */
    public int run(ScanInputs inputs, List<Alert> alerts, PrintStream out, PrintStream err) {
        if (inputs.isEmpty()) {
            err.println(NO_INPUT);
            return EXIT_ERROR;
        }
        List<Judgment> judgments = alerts.stream().map(engine::triage).toList();
        reporter.report(judgments, out);
        return exitCodeFor(judgments);
    }

    /** 입력에서 경고를 찾아 근거를 모으고 판단한다. 지금은 --src만 처리한다. */
    public int scan(ScanInputs inputs, PrintStream out, PrintStream err) {
        if (inputs.isEmpty()) {
            err.println(NO_INPUT);
            return EXIT_ERROR;
        }
        List<Judgment> judgments = new ArrayList<>();
        if (inputs.src() != null) {
            if (indexer == null) {
                err.println("색인기가 설정되지 않았다.");
                return EXIT_ERROR;
            }
            if (!Files.isDirectory(inputs.src())) {
                err.println("--src 폴더가 없다: " + inputs.src());
                return EXIT_ERROR;
            }
            ProjectIndex index;
            try {
                index = indexer.index(inputs.src());
            } catch (IOException e) {
                err.println("소스를 읽지 못했다: " + e.getMessage());
                return EXIT_ERROR;
            }
            out.println(indexSummary(index));
            out.println();
            judgments.addAll(judge(index));
        }
        reporter.report(judgments, out);
        return exitCodeFor(judgments);
    }

    /** 색인 하나에 탐지기 → 수집기 → 판단을 돌린다. */
    public List<Judgment> judge(ProjectIndex index) {
        List<Judgment> judgments = new ArrayList<>();
        for (Detector detector : detectors) {
            for (Alert alert : detector.detect(index)) {
                List<Evidence> evidences = new ArrayList<>();
                for (EvidenceCollector collector : collectors) {
                    evidences.addAll(collector.collect(alert, index));
                }
                judgments.add(engine.triage(alert, evidences));
            }
        }
        return judgments;
    }

    static String indexSummary(ProjectIndex index) {
        SourceIndex.Stats stats = index.sources().stats();
        return "색인: Java " + stats.javaFiles() + "개 (파싱 실패 " + stats.parseFailures() + ")"
                + " · Mapper XML " + index.mappers().mapperFileCount() + "개"
                + (index.mappers().failedFiles().isEmpty() ? "" : " (읽기 실패 " + index.mappers().failedFiles().size() + ")")
                + " · JSP " + index.jsps().fileCount() + "개"
                + " · 필터 등록 " + index.filters().filters().size() + "개"
                + " · 해석 못 한 호출 " + stats.unresolvedCalls() + " · 프로젝트 밖 호출 " + stats.externalCalls();
    }

    static int exitCodeFor(List<Judgment> judgments) {
        boolean confirmed = judgments.stream()
                .anyMatch(j -> j.disposition() == Disposition.CONFIRMED);
        return confirmed ? EXIT_CONFIRMED : EXIT_OK;
    }
}
