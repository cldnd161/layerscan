package io.layerscan.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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

    @Test
    void 모르는_format은_종료코드_2() {
        assertThat(LayerscanCli.execute("scan", "--deploy", "samples/vuln-groupware/deploy/legacy",
                "--format", "html")).isEqualTo(2);
    }
}
