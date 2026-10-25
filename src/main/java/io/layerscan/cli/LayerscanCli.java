package io.layerscan.cli;

import io.layerscan.report.ConsoleReporter;
import io.layerscan.triage.TriageEngine;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;

/** 명령줄 진입점. 옵션만 받아 ScanRunner에 넘긴다. */
@Command(name = "layerscan", mixinStandardHelpOptions = true, version = "layerscan 0.1.0",
        description = "보안 경고마다 판단 근거를 모아 처분을 추천하는 트리아지 보조 도구",
        subcommands = LayerscanCli.ScanCommand.class)
public final class LayerscanCli implements Runnable {

    @Spec
    CommandSpec spec;

    public static void main(String[] args) {
        System.exit(execute(args));
    }

    static int execute(String... args) {
        return new CommandLine(new LayerscanCli())
                // picocli 기본값은 예외 시 1인데, 1은 "CONFIRMED 있음"이므로 2로 바꾼다.
                .setExecutionExceptionHandler((ex, cmd, parseResult) -> {
                    cmd.getErr().println("실행 오류: " + ex.getMessage());
                    return ScanRunner.EXIT_ERROR;
                })
                .execute(args);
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

        @Option(names = "--deploy", paramLabel = "<dir>", description = "배포 폴더")
        Path deploy;

        @Option(names = "--nginx", paramLabel = "<conf>", description = "nginx 설정 파일")
        Path nginx;

        @Option(names = "--target", paramLabel = "<url>", description = "실행 중인 샘플 앱 주소 (localhost만)")
        String target;

        @Option(names = "--import", paramLabel = "<sarif>", description = "외부 도구 SARIF 결과")
        Path importFile;

        @Override
        public Integer call() {
            ScanInputs inputs = new ScanInputs(src, deploy, nginx, target, importFile);
            // P0: 탐지기와 SARIF 가져오기가 아직 없어 경고 목록은 비어 있다.
            return new ScanRunner(new TriageEngine(), new ConsoleReporter())
                    .run(inputs, List.of(), System.out, System.err);
        }
    }
}
