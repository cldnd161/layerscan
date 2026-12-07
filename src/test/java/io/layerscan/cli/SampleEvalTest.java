package io.layerscan.cli;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * eval을 샘플 정답표로 돌린다 (12/4 P5-b, JDK만). 소스 색인은 {@link SampleFullIndex}(세트 1·2·8 7건이 나오는 손 색인),
 * 배포 폴더와 nginx.conf·Mapper XML·JSP·web.xml은 실제 파일. 실제 JavaParser 색인으로는 실제 색인을 쓰는 EvalIntegrationTest가 본다.
 */
class SampleEvalTest {

    private static final Path ROOT = SampleFullIndex.ROOT;
    private static final Path TRUTH = ROOT.resolve("ground-truth.csv");
    private static final Path LEGACY = ROOT.resolve("deploy/legacy");
    private static final Path HARDENED = ROOT.resolve("deploy/hardened");

    private record Run(int code, String out, String err) {
    }

    private static Run eval(Path truth, ScanInputs inputs, Path output) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = new EvalRunner(ScanRunner.standard(SampleFullIndex.indexer())).eval(truth, inputs, output,
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static Run eval(Path deploy) {
        return eval(TRUTH, new ScanInputs(ROOT, deploy, deploy == null ? null : deploy.resolve("nginx.conf"), null, null),
                null);
    }

    @Test
    void src만_주면_9행_평가_7_7_일치_경고_없음_2_종료_코드_0() {
        Run run = eval(null);

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out())
                .contains("\n정답표: 28행 (평가 대상 9 · 이번 실행에서 보지 않음 3 · MVP 범위 밖 16)\n")
                .contains("판정 일치 7/7 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0\n")
                .contains("[일치]  1 vuln  module-a-mvc/src/main/resources/mapper/BoardMapper.xml:15  CONFIRMED\n")
                .contains("[일치]  1 safe  module-a-mvc/src/main/resources/mapper/BoardMapper.xml:8  LIKELY_FALSE_POSITIVE\n")
                .contains("[경고 없음]  2 safe  module-a-mvc/src/main/java/io/layerscan/sample/groupware/notice/"
                        + "NoticeController.java:38  (정답 LIKELY_FALSE_POSITIVE)\n")
                .contains("[경고 없음]  2 safe  module-a-mvc/src/main/webapp/WEB-INF/views/notice/detail.jsp:34"
                        + "  (정답 LIKELY_FALSE_POSITIVE)\n")
                .contains("[일치]  8 safe  module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/"
                        + "BoardController.java:37  LIKELY_FALSE_POSITIVE\n")
                .contains("[일치]  8 vuln  module-b-auth/src/main/java/io/layerscan/sample/auth/"
                        + "AuthPreviewController.java:16  CONFIRMED\n")
                .contains("MVP 범위 밖: CODE-003 2 · CODE-004 2 · DEP-003 1 · RUN-002 2 · (rule 없음) 6 · OUT_OF_SCOPE 3\n")
                .contains("이번 실행에서 보지 않음: deploy/legacy/… 1 · deploy/hardened/… 2\n")
                .doesNotContain("[미탐]").doesNotContain("[오탐]").doesNotContain("[불일치]").doesNotContain("[정답표에 없음]")
                .doesNotContain("경계 정보 없음")
                .doesNotContain("\r");
        assertThat(run.out()).startsWith("색인: Java 0개");
        assertThat(run.err()).isEmpty();
    }

    @Test
    void legacy를_더하면_10행_8_8_일치이고_hardened_두_행은_보지_않음() {
        Run run = eval(LEGACY);

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out())
                .contains("정답표: 28행 (평가 대상 10 · 이번 실행에서 보지 않음 2 · MVP 범위 밖 16)\n")
                .contains("판정 일치 8/8 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0\n")
                .contains("[일치]  5 vuln  deploy/legacy/static/backup_20240115.zip  CONFIRMED\n")
                .contains("이번 실행에서 보지 않음: deploy/hardened/… 2\n")
                .doesNotContain("[미탐]");
    }

    @Test
    void hardened를_더하면_11행_9_9_일치() {
        Run run = eval(HARDENED);

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out())
                .contains("정답표: 28행 (평가 대상 11 · 이번 실행에서 보지 않음 1 · MVP 범위 밖 16)\n")
                .contains("판정 일치 9/9 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0\n")
                .contains("[일치]  5 safe  deploy/hardened/static/backup_20240115.zip  CONTROLLED_ELSEWHERE\n")
                .contains("[일치]  5 safe  deploy/hardened/static/js/app.js.gz  LIKELY_FALSE_POSITIVE\n")
                .contains("이번 실행에서 보지 않음: deploy/legacy/… 1\n");
    }

    @Test
    void 함정_deploy만_주면_소스_행은_미탐이_아니라_보지_않음() {
        Run run = eval(TRUTH, new ScanInputs(null, LEGACY, LEGACY.resolve("nginx.conf"), null, null), null);

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out()).startsWith("배포: 파일 4개 (legacy)")
                .contains("정답표: 28행 (평가 대상 1 · 이번 실행에서 보지 않음 11 · MVP 범위 밖 16)\n")
                .contains("판정 일치 1/1 · 미탐 0")
                // 표시 경로는 "legacy/…"지만 정답표 폴더 기준으로 맞춘다
                .contains("[일치]  5 vuln  deploy/legacy/static/backup_20240115.zip  CONFIRMED\n");
    }

    /** 경고가 하나도 나오지 않는 색인으로 임시 폴더의 정답표를 평가한다 (샘플 폴더에 아무것도 쓰지 않음). */
    private static Run evalEmpty(String rows) throws IOException {
        Path dir = Files.createTempDirectory("layerscan-eval");
        Path truth = dir.resolve("ground-truth.csv");
        try {
            Files.writeString(truth, io.layerscan.eval.GroundTruth.HEADER + "\n" + rows, StandardCharsets.UTF_8);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            int code = new EvalRunner(ScanRunner.standard(root -> new io.layerscan.index.ProjectIndex(root,
                    io.layerscan.index.SourceIndex.empty(),
                    new io.layerscan.index.MapperXmlIndex(java.util.List.of(), java.util.List.of(), 0, java.util.List.of()),
                    new io.layerscan.index.ModuleLocator(root))))
                    .eval(truth, new ScanInputs(dir, null, null, null, null), null,
                            new PrintStream(out, true, StandardCharsets.UTF_8),
                            new PrintStream(err, true, StandardCharsets.UTF_8));
            return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
        } finally {
            Files.deleteIfExists(truth);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void 미탐이_하나라도_있으면_종료_코드_1() throws IOException {
        Run run = evalEmpty("2,vuln,web/list.jsp,3,CODE-002,XSS,CWE-79,CONFIRMED,OUTPUT_CONTEXT,경고가 안 나오는 행\n");

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_PROBLEMS);
        assertThat(run.out()).contains("판정 일치 0/0 · 미탐 1")
                .contains("[미탐]  2 vuln  web/list.jsp:3  (정답 CONFIRMED)\n");
    }

    @Test
    void 함정_범위_밖_행과_경고_없는_안전_행만_있으면_종료_코드_0() throws IOException {
        Run run = evalEmpty("3,vuln,web/User.java,23,CODE-003,AUTHZ,CWE-639,CONFIRMED,INPUT_SOURCE,범위 밖\n"
                + "2,safe,web/detail.jsp,34,CODE-002,XSS,CWE-79,LIKELY_FALSE_POSITIVE,OUTPUT_CONTEXT,경고 없음\n");

        assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
        assertThat(run.out()).contains("정답표: 2행 (평가 대상 1 · 이번 실행에서 보지 않음 0 · MVP 범위 밖 1)\n")
                .contains("경고 없음(안전 행) 1");
    }

    @Test
    void output이_있으면_같은_내용을_UTF8_파일에_쓰고_줄_끝은_LF() throws IOException {
        Path dir = Files.createTempDirectory("layerscan-eval");
        Path file = dir.resolve("sub/eval.txt");
        try {
            Run run = eval(TRUTH, new ScanInputs(ROOT, null, null, null, null), file);

            assertThat(run.code()).isEqualTo(EvalRunner.EXIT_CLEAN);
            assertThat(run.out()).isEqualTo("결과 저장: " + file + "\n");
            assertThat(Files.readString(file, StandardCharsets.UTF_8)).isEqualTo(eval(null).out())
                    .doesNotContain("\r");
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(file.getParent());
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void 정답표가_없거나_형식이_틀리면_종료_코드_2() throws IOException {
        Run missing = eval(ROOT.resolve("no-such.csv"), new ScanInputs(ROOT, null, null, null, null), null);
        assertThat(missing.code()).isEqualTo(ScanRunner.EXIT_ERROR);
        assertThat(missing.err()).contains("--truth");

        Path bad = Files.createTempFile("layerscan-truth", ".csv");
        try {
            Files.writeString(bad, "set_id,variant,file\n1,vuln,a.xml\n", StandardCharsets.UTF_8);
            Run run = eval(bad, new ScanInputs(ROOT, null, null, null, null), null);
            assertThat(run.code()).isEqualTo(ScanRunner.EXIT_ERROR);
            assertThat(run.err()).contains("헤더");
            assertThat(run.out()).isEmpty();
        } finally {
            Files.deleteIfExists(bad);
        }
    }

    @Test
    void 입력이_없거나_nginx만_주면_종료_코드_2() {
        assertThat(eval(TRUTH, new ScanInputs(null, null, null, null, null), null).code())
                .isEqualTo(ScanRunner.EXIT_ERROR);
        Run nginxOnly = eval(TRUTH, new ScanInputs(null, null, LEGACY.resolve("nginx.conf"), null, null), null);
        assertThat(nginxOnly.code()).isEqualTo(ScanRunner.EXIT_ERROR);
        assertThat(nginxOnly.err()).contains("--nginx는 --deploy와 함께");
    }
}
