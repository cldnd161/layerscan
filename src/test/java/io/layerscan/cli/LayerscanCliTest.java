package io.layerscan.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
}
