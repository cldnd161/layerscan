package io.layerscan.cli;

import io.layerscan.detect.Detector;
import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.detect.code.SqlDollarDetector;
import io.layerscan.detect.deploy.DangerousArtifactDetector;
import io.layerscan.evidence.ArtifactOwnershipCollector;
import io.layerscan.evidence.DefenseCollector;
import io.layerscan.evidence.EvidenceCollector;
import io.layerscan.evidence.InputSourceCollector;
import io.layerscan.evidence.OutputContextCollector;
import io.layerscan.evidence.OwnershipCollector;
import io.layerscan.evidence.ServingControlCollector;
import io.layerscan.index.DeployIndex;
import io.layerscan.index.NginxConfParser;
import io.layerscan.index.NginxConfig;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.ProjectIndexer;
import io.layerscan.index.SourceIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;
import io.layerscan.model.Judgment;
import io.layerscan.report.ConsoleReporter;
import io.layerscan.report.SarifReporter;
import io.layerscan.triage.TriageEngine;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
    private static final String NO_SCAN_INPUT =
            "scan에는 --src 또는 --deploy가 필요하다. (--target·--import는 아직 처리하지 않는다)";

    private final TriageEngine engine;
    private final ConsoleReporter reporter;
    private final SarifReporter sarif = new SarifReporter();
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

    /**
     * 기본 구성: CODE-001·CODE-002(JSP·@ResponseBody)·DEP-001 탐지기,
     * ① 입력 출처·② 출력 맥락·③ 중간 방어·⑤ 코드 소유(소스·배포 파일)·⑥ 통제 위치(nginx) 수집기.
     */
    public static ScanRunner standard(ProjectIndexer indexer) {
        return new ScanRunner(new TriageEngine(), new ConsoleReporter(), indexer,
                List.of(new SqlDollarDetector(), new JspOutputDetector(), new ResponseBodyOutputDetector(),
                        new DangerousArtifactDetector()),
                List.of(new InputSourceCollector(), new OutputContextCollector(), DefenseCollector.standard(),
                        new OwnershipCollector(), new ArtifactOwnershipCollector(), new ServingControlCollector()));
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

    /**
     * 입력에서 경고를 찾아 근거를 모으고 판단한다. --src(소스)와 --deploy(배포 폴더, --nginx 선택)를 처리한다.
     * 둘 다 없으면 종료 코드 2다. --target·--import는 아직 받기만 한다.
     */
    public int scan(ScanInputs inputs, PrintStream out, PrintStream err) {
        return scan(inputs, OutputOptions.DEFAULT, out, err);
    }

    /**
     * {@link #scan(ScanInputs, PrintStream, PrintStream)}에 출력 형식을 더한 것. 판단과 종료 코드는 형식과 상관없이 같다.
     * <ul>
     *   <li>콘솔: 색인·배포 요약 줄 + 빈 줄 + 리포트. {@code --output}이 있으면 이 내용을 그대로 파일에 쓴다.</li>
     *   <li>SARIF: JSON만 결과로 쓴다. 요약 줄은 결과가 표준 출력이면 표준 오류로, 파일이면 표준 출력으로 보낸다
     *       (표준 출력을 그대로 SARIF 파일로 받을 수 있게).</li>
     *   <li>{@code --output}으로 파일을 쓰면 표준 출력에 "결과 저장: <파일>"을 남긴다.</li>
     * </ul>
     */
    public int scan(ScanInputs inputs, OutputOptions options, PrintStream out, PrintStream err) {
        if (inputs.isEmpty()) {
            err.println(NO_INPUT);
            return EXIT_ERROR;
        }
        if (inputs.nginx() != null && inputs.deploy() == null) {
            err.println("--nginx는 --deploy와 함께 써야 한다 (--deploy 폴더를 서빙하는 설정).");
            return EXIT_ERROR;
        }
        if (inputs.src() == null && inputs.deploy() == null) {
            err.println(NO_SCAN_INPUT);
            return EXIT_ERROR;
        }
        if (inputs.src() != null && !Files.isDirectory(inputs.src())) {
            err.println("--src 폴더가 없다: " + inputs.src());
            return EXIT_ERROR;
        }
        if (inputs.deploy() != null && !Files.isDirectory(inputs.deploy())) {
            err.println("--deploy 폴더가 없다: " + inputs.deploy());
            return EXIT_ERROR;
        }
        if (inputs.nginx() != null && !Files.isRegularFile(inputs.nginx())) {
            err.println("--nginx 파일이 없다: " + inputs.nginx());
            return EXIT_ERROR;
        }

        if (options.output() != null && Files.isDirectory(options.output())) {
            err.println("--output은 파일이어야 한다 (폴더가 주어짐): " + options.output());
            return EXIT_ERROR;
        }

        // 색인·배포 요약 줄. 형식에 따라 보낼 곳이 달라 모아 두었다가 쓴다.
        List<String> notes = new ArrayList<>();
        ProjectIndex index = null;
        if (inputs.src() != null) {
            if (indexer == null) {
                err.println("색인기가 설정되지 않았다.");
                return EXIT_ERROR;
            }
            try {
                index = indexer.index(inputs.src());
            } catch (IOException e) {
                err.println("소스를 읽지 못했다: " + e.getMessage());
                return EXIT_ERROR;
            }
            notes.add(indexSummary(index));
        }
        if (inputs.deploy() != null) {
            DeployIndex deploy;
            try {
                deploy = DeployIndex.scan(inputs.deploy(), inputs.src());
            } catch (IOException e) {
                err.println("배포 폴더를 읽지 못했다: " + e.getMessage());
                return EXIT_ERROR;
            }
            if (inputs.nginx() != null) {
                deploy = deploy.withNginx(NginxConfParser.parse(inputs.nginx(),
                        DeployIndex.displayPath(inputs.nginx(), inputs.src())));
            }
            index = index == null ? ProjectIndex.deployOnly(deploy) : index.withDeploy(deploy);
            notes.add(deploySummary(deploy));
        }
        List<Judgment> judgments = judge(index);
        int code = exitCodeFor(judgments);

        if (options.output() == null) {
            if (options.format() == OutputOptions.Format.SARIF) {
                notes.forEach(err::println);
            }
            write(judgments, notes, options, out);
            return code;
        }
        try {
            Path parent = options.output().toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            try (PrintStream file = new PrintStream(Files.newOutputStream(options.output()), false,
                    StandardCharsets.UTF_8)) {
                write(judgments, notes, options, file);
                if (file.checkError()) {
                    throw new IOException("쓰기 실패");
                }
            }
        } catch (IOException e) {
            err.println("결과 파일을 쓰지 못했다: " + options.output() + " (" + e.getMessage() + ")");
            return EXIT_ERROR;
        }
        if (options.format() == OutputOptions.Format.SARIF) {
            notes.forEach(out::println);
        }
        out.println("결과 저장: " + options.output());
        return code;
    }

    /** 결과 본문을 쓴다. 콘솔이면 요약 줄 + 빈 줄 + 리포트(--plain이면 목록만), SARIF면 JSON만. */
    private void write(List<Judgment> judgments, List<String> notes, OutputOptions options, PrintStream dest) {
        if (options.format() == OutputOptions.Format.SARIF) {
            sarif.report(judgments, options.plain(), dest);
            return;
        }
        notes.forEach(dest::println);
        dest.println();
        if (options.plain()) {
            reporter.reportPlain(judgments, dest);
        } else {
            reporter.report(judgments, dest);
        }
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

    /** 예: "배포: 파일 4개 (deploy/hardened) · nginx deploy/hardened/nginx.conf (server 1개, location 3개)" */
    static String deploySummary(DeployIndex deploy) {
        NginxConfig nginx = deploy.nginx();
        String conf;
        if (nginx == null) {
            conf = "nginx 설정 없음";
        } else if (nginx.error() != null) {
            conf = "nginx " + nginx.path() + " (읽기 실패: " + nginx.error() + ")";
        } else {
            int locations = nginx.servers().stream().mapToInt(s -> s.locations().size()).sum();
            conf = "nginx " + nginx.path() + " (server " + nginx.servers().size() + "개, location " + locations + "개)";
        }
        return "배포: 파일 " + deploy.files().size() + "개 (" + deploy.prefix() + ") · " + conf;
    }

    static int exitCodeFor(List<Judgment> judgments) {
        boolean confirmed = judgments.stream()
                .anyMatch(j -> j.disposition() == Disposition.CONFIRMED);
        return confirmed ? EXIT_CONFIRMED : EXIT_OK;
    }
}
