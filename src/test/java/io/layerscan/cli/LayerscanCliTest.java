package io.layerscan.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class LayerscanCliTest {

    @Test
    void scan에_입력이_없으면_종료코드_2() {
        assertThat(LayerscanCli.execute("scan")).isEqualTo(2);
    }

    @Test
    void 하위_명령_없이_실행하면_종료코드_2() {
        assertThat(LayerscanCli.execute()).isEqualTo(2);
    }

    @Test
    void 모르는_옵션은_종료코드_2이고_1이_아니다() {
        assertThat(LayerscanCli.execute("scan", "--no-such-option")).isEqualTo(2);
    }

    @Test
    void deploy와_nginx_옵션으로_세트5_legacy를_돌리면_CONFIRMED가_있어_종료코드_1() {
        assertThat(LayerscanCli.execute("scan", "--deploy", "samples/vuln-groupware/deploy/legacy",
                "--nginx", "samples/vuln-groupware/deploy/legacy/nginx.conf")).isEqualTo(1);
    }

    @Test
    void nginx만_주면_종료코드_2() {
        assertThat(LayerscanCli.execute("scan", "--nginx", "samples/vuln-groupware/deploy/legacy/nginx.conf"))
                .isEqualTo(2);
    }

    @Test
    void src만_주면_경고_0건으로_종료코드_0(@TempDir Path src) {
        assertThat(LayerscanCli.execute("scan", "--src", src.toString())).isEqualTo(0);
    }

    @Test
    void format_sarif와_output으로_legacy를_돌리면_파일이_생기고_종료코드_1(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("build/layerscan.sarif");

        int code = LayerscanCli.execute("scan", "--deploy", "samples/vuln-groupware/deploy/legacy",
                "--nginx", "samples/vuln-groupware/deploy/legacy/nginx.conf",
                "--format", "sarif", "--output", file.toString());

        assertThat(code).isEqualTo(1);
        String json = Files.readString(file, StandardCharsets.UTF_8);
        assertThat(json).startsWith("{\n").contains("\"version\": \"2.1.0\"").contains("\"ruleId\": \"DEP-001\"");
    }

    @Test
    void plain도_종료코드는_그대로_1이고_format은_대소문자를_가리지_않는다() {
        assertThat(LayerscanCli.execute("scan", "--deploy", "samples/vuln-groupware/deploy/legacy",
                "--nginx", "samples/vuln-groupware/deploy/legacy/nginx.conf", "--plain")).isEqualTo(1);
        assertThat(LayerscanCli.execute("scan", "--deploy", "samples/vuln-groupware/deploy/legacy",
                "--nginx", "samples/vuln-groupware/deploy/legacy/nginx.conf", "--format", "SARIF", "--plain"))
                .isEqualTo(1);
    }

    @Test
    void eval은_샘플_정답표와_src로_종료코드_0() {
        assertThat(LayerscanCli.execute("eval", "--truth", "samples/vuln-groupware/ground-truth.csv",
                "--src", "samples/vuln-groupware")).isEqualTo(0);
    }

    @Test
    void eval에_truth가_없거나_파일이_없으면_종료코드_2() {
        assertThat(LayerscanCli.execute("eval", "--src", "samples/vuln-groupware")).isEqualTo(2);
        assertThat(LayerscanCli.execute("eval", "--truth", "samples/vuln-groupware/no-such.csv",
                "--src", "samples/vuln-groupware")).isEqualTo(2);
    }

    /** System.out·System.err를 MS949 스트림으로 바꿔 실행한다 (한국어 Windows 콘솔 흉내). */
    private record Captured(int code, String out, String err) {
    }

    private static Captured runMs949(String... args) {
        Charset ms949 = Charset.forName("MS949");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        PrintStream oldOut = System.out;
        PrintStream oldErr = System.err;
        try {
            System.setOut(new PrintStream(out, true, ms949));
            System.setErr(new PrintStream(err, true, ms949));
            int code = LayerscanCli.execute(args);
            return new Captured(code, out.toString(ms949), err.toString(ms949));
        } finally {
            System.setOut(oldOut);
            System.setErr(oldErr);
        }
    }

    private static String squash(String text) {
        return text.replaceAll("\\s+", "");
    }

    @Test
    void scan_help는_콘솔_문자셋으로_한글이_그대로이고_import_target에_미지원이_적혀_있다() {
        Captured run = runMs949("scan", "--help");

        assertThat(run.code()).isEqualTo(0);
        // 설명이 너비에 맞춰 줄바꿈될 수 있으므로 공백을 지우고 비교한다
        assertThat(squash(run.out()))
                .contains(squash("--import=<sarif>"))
                .contains(squash("외부 도구 SARIF 결과 (0.1.0에서는 지원하지 않음)"))
                .contains(squash("--target=<url>"))
                .contains(squash("실행 중인 샘플 앱 주소 (localhost만) (0.1.0에서는 지원하지 않음)"))
                .contains(squash("소스 코드 디렉터리"));
        assertThat(run.out()).doesNotContain("\r");
    }

    @Test
    void version은_layerscan_0_1_0이고_eval_사용법_오류도_한글이_깨지지_않는다() {
        Captured version = runMs949("--version");
        Captured usage = runMs949("eval", "--src", "samples/vuln-groupware");

        assertThat(version.code()).isEqualTo(0);
        assertThat(version.out()).isEqualTo("layerscan 0.1.0\n");
        assertThat(usage.code()).isEqualTo(2);
        // 함정: 사용법 오류는 표준 오류로 간다. UTF-8로 썼다면 MS949로 되돌릴 때 이 문장이 나오지 않는다
        assertThat(squash(usage.err())).contains(squash("정답표 CSV (ground-truth.csv)"));
        assertThat(usage.err()).doesNotContain("\r");
    }

    @Test
    void 모르는_format은_종료코드_2() {
        assertThat(LayerscanCli.execute("scan", "--deploy", "samples/vuln-groupware/deploy/legacy",
                "--format", "html")).isEqualTo(2);
    }
}
