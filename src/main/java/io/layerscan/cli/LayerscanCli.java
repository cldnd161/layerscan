package io.layerscan.cli;

import io.layerscan.LayerscanVersion;
import io.layerscan.index.DefaultProjectIndexer;
import io.layerscan.report.Lines;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

import java.nio.file.Path;
import java.util.concurrent.Callable;

/** 명령줄 진입점. 옵션만 받아 ScanRunner·EvalRunner에 넘긴다. */
@Command(name = "layerscan", mixinStandardHelpOptions = true, version = "layerscan " + LayerscanVersion.VALUE,
        description = "보안 경고마다 판단 근거를 모아 처분을 추천하는 트리아지 보조 도구",
        subcommands = {LayerscanCli.ScanCommand.class, LayerscanCli.EvalCommand.class})
public final class LayerscanCli implements Runnable {

    @Spec
    CommandSpec spec;

    public static void main(String[] args) {
        System.exit(execute(args));
    }

    static int execute(String... args) {
        CommandLine cli = new CommandLine(new LayerscanCli())
                // 도움말·사용법 오류도 본 출력(System.out·System.err)과 같은 스트림·문자셋, 줄 끝 '\n'으로 쓴다.
                // JDK 19 이후 System.out은 stdout.encoding(예: MS949)으로 쓰는데 Charset.defaultCharset()는 UTF-8이라,
                // 기본 문자셋 작성기로 쓰면 한국어 Windows 콘솔에서 한글이 깨진다 (12/7 P5-c).
                // 하위 명령은 생성자에서 이미 등록됐으므로 함께 적용된다.
                .setOut(Lines.writer(System.out))
                .setErr(Lines.writer(System.err))
                // --format sarif / SARIF 둘 다 받는다
                .setCaseInsensitiveEnumValuesAllowed(true)
                // picocli 기본값은 예외 시 1인데, 1은 "CONFIRMED 있음"이므로 2로 바꾼다.
                .setExecutionExceptionHandler((ex, cmd, parseResult) -> {
                    cmd.getErr().print("실행 오류: " + ex.getMessage() + "\n");
                    cmd.getErr().flush();
                    return ScanRunner.EXIT_ERROR;
                });
        int code = cli.execute(args);
        // print로 쓴 도움말이 작성기 버퍼에 남지 않게 한다 (main은 바로 System.exit)
        cli.getOut().flush();
        cli.getErr().flush();
        return code;
    }

    @Override
    public void run() {
        // 하위 명령 없이 실행하면 사용법 오류(종료 코드 2)로 처리한다.
        throw new ParameterException(spec.commandLine(), "명령을 지정해야 한다 (예: scan)");
    }

    @Command(name = "scan", mixinStandardHelpOptions = true,
            description = "경고를 모아 근거를 붙이고 처분을 추천한다.")
    static final class ScanCommand implements Callable<Integer> {

        @Option(names = "--src", paramLabel = "<dir>", description = "소스 코드 디렉터리")
        Path src;

        @Option(names = "--deploy", paramLabel = "<dir>",
                description = "배포 폴더 (웹서버 문서 루트로 본다: 이 폴더 기준 상대 경로가 요청 URL)")
        Path deploy;

        @Option(names = "--nginx", paramLabel = "<conf>", description = "--deploy 폴더를 서빙하는 nginx 설정 파일")
        Path nginx;

        @Option(names = "--target", paramLabel = "<url>", description = "실행 중인 샘플 앱 주소 (localhost만) (0.1.0에서는 지원하지 않음)")
        String target;

        @Option(names = "--import", paramLabel = "<sarif>", description = "외부 도구 SARIF 결과 (0.1.0에서는 지원하지 않음)")
        Path importFile;

        @Option(names = "--format", paramLabel = "<format>", defaultValue = "CONSOLE",
                description = "출력 형식: console(기본) 또는 sarif (SARIF 2.1.0)")
        OutputOptions.Format format;

        @Option(names = "--plain",
                description = "경고 목록만 출력 (처분·확신도·근거·소명 초안을 숨김). 종료 코드는 그대로")
        boolean plain;

        @Option(names = "--output", paramLabel = "<file>",
                description = "결과를 UTF-8 파일로 쓴다 (없으면 표준 출력). console·sarif 둘 다")
        Path output;

        @Override
        public Integer call() {
            ScanInputs inputs = new ScanInputs(src, deploy, nginx, target, importFile);
            // --src(소스)와 --deploy(+ --nginx)를 처리한다. --target·--import는 아직 받기만 한다.
            return ScanRunner.standard(new DefaultProjectIndexer())
                    .scan(inputs, new OutputOptions(format, plain, output), System.out, System.err);
        }
    }

    @Command(name = "eval", mixinStandardHelpOptions = true,
            description = "scan 결과를 정답표와 비교한다 (기술적 정답만, 확신도는 보지 않음).")
    static final class EvalCommand implements Callable<Integer> {

        @Option(names = "--truth", paramLabel = "<csv>", required = true, description = "정답표 CSV (ground-truth.csv)")
        Path truth;

        @Option(names = "--src", paramLabel = "<dir>", description = "소스 코드 디렉터리")
        Path src;

        @Option(names = "--deploy", paramLabel = "<dir>", description = "배포 폴더")
        Path deploy;

        @Option(names = "--nginx", paramLabel = "<conf>", description = "--deploy 폴더를 서빙하는 nginx 설정 파일")
        Path nginx;

        @Option(names = "--output", paramLabel = "<file>", description = "결과를 UTF-8 파일로 쓴다 (없으면 표준 출력)")
        Path output;

        @Override
        public Integer call() {
            return new EvalRunner(ScanRunner.standard(new DefaultProjectIndexer()))
                    .eval(truth, new ScanInputs(src, deploy, nginx, null, null), output, System.out, System.err);
        }
    }
}
