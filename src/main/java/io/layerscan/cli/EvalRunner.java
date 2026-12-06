package io.layerscan.cli;

import io.layerscan.eval.Boundaries;
import io.layerscan.eval.EvalPaths;
import io.layerscan.eval.EvalReport;
import io.layerscan.eval.Evaluator;
import io.layerscan.eval.GroundTruth;
import io.layerscan.model.Judgment;
import io.layerscan.report.Lines;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static io.layerscan.report.Lines.line;

/**
 * eval 명령 (12/4 P5-b): scan과 같은 입력으로 scan을 내부에서 돌리고 판정 목록을 정답표와 비교한다.
 * SARIF를 다시 읽지 않는다 (JSON 파서 의존성 없이, P5-a 검수 제안 1 결정).
 *
 * <p>출력: 색인·배포 요약 줄 + 빈 줄 + {@link EvalReport}. {@code --output}이 있으면 같은 내용을 UTF-8 파일에 쓰고
 * 표준 출력에는 "결과 저장: <파일>"만 남긴다 (scan과 같음). 줄 끝은 '\n'.</p>
 *
 * <p>종료 코드: 미탐·오탐·불일치·정답표에 없는 경고가 없으면 0, 있으면 1, 실행 오류(입력·정답표 형식) 2.</p>
 */
public final class EvalRunner {

    public static final int EXIT_CLEAN = 0;
    public static final int EXIT_PROBLEMS = 1;

    private final ScanRunner scanner;

    public EvalRunner(ScanRunner scanner) {
        this.scanner = scanner;
    }

    public int eval(Path truth, ScanInputs inputs, Path output, PrintStream out, PrintStream err) {
        if (truth == null || !Files.isRegularFile(truth)) {
            line(err, "--truth 정답표 파일이 없다: " + truth);
            return ScanRunner.EXIT_ERROR;
        }
        if (inputs.src() == null && inputs.deploy() == null && inputs.nginx() == null) {
            line(err, "eval에는 --src 또는 --deploy가 필요하다 (scan과 같은 입력).");
            return ScanRunner.EXIT_ERROR;
        }
        String problem = ScanRunner.checkInputs(inputs);
        if (problem == null) {
            problem = ScanRunner.checkOutput(output);
        }
        if (problem != null) {
            line(err, problem);
            return ScanRunner.EXIT_ERROR;
        }
        GroundTruth groundTruth;
        try {
            groundTruth = GroundTruth.read(truth);
        } catch (IOException e) {
            line(err, "정답표를 읽지 못했다: " + truth + " (" + e.getMessage() + ")");
            return ScanRunner.EXIT_ERROR;
        } catch (GroundTruth.FormatException e) {
            line(err, e.getMessage());
            return ScanRunner.EXIT_ERROR;
        }

        ScanRunner.Prepared prepared = scanner.prepare(inputs, err);
        if (prepared == null) {
            return ScanRunner.EXIT_ERROR;
        }
        List<Judgment> judgments = scanner.judge(prepared.index());
        EvalPaths paths = EvalPaths.of(truth, inputs.src(), prepared.index().deploy());
        Evaluator.Result result;
        try {
            result = Evaluator.evaluate(groundTruth, judgments, paths, Boundaries.from(prepared.index(), paths));
        } catch (GroundTruth.FormatException e) {
            line(err, e.getMessage());
            return ScanRunner.EXIT_ERROR;
        }
        int code = result.clean() ? EXIT_CLEAN : EXIT_PROBLEMS;

        String report = EvalReport.format(result);
        if (output == null) {
            write(prepared.notes(), report, out);
            return code;
        }
        if (!ScanRunner.writeFile(output, dest -> write(prepared.notes(), report, dest), err)) {
            return ScanRunner.EXIT_ERROR;
        }
        line(out, "결과 저장: " + output);
        return code;
    }

    private static void write(List<String> notes, String report, PrintStream dest) {
        notes.forEach(n -> line(dest, n));
        Lines.blank(dest);
        dest.print(report);
        dest.flush();
    }
}
