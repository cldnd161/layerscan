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
    void src만_주면_경고_0건으로_종료코드_0(@TempDir Path src) {
        assertThat(LayerscanCli.execute("scan", "--src", src.toString())).isEqualTo(0);
    }
}
