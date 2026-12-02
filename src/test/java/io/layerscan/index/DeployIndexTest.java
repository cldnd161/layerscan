package io.layerscan.index;

import io.layerscan.index.DeployIndex.DeployFile;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/** 배포 폴더 색인: 상대 경로·요청 URL·표시 경로. */
class DeployIndexTest {

    private static final Path SAMPLE = Path.of("samples/vuln-groupware");
    private static final Path LEGACY = SAMPLE.resolve("deploy/legacy");

    @Test
    void src_안의_배포_폴더는_src_기준_상대_경로로_표시한다() throws IOException {
        DeployIndex index = DeployIndex.scan(LEGACY, SAMPLE);

        assertThat(index.prefix()).isEqualTo("deploy/legacy");
        assertThat(index.files()).extracting(DeployFile::relativePath).containsExactly(
                "nginx.conf", "static/backup_20240115.zip", "static/js/app.js", "static/js/old-lib.js");
        DeployFile zip = index.files().get(1);
        assertThat(zip.displayPath()).isEqualTo("deploy/legacy/static/backup_20240115.zip");
        assertThat(zip.url()).isEqualTo("/static/backup_20240115.zip");
        assertThat(zip.fileName()).isEqualTo("backup_20240115.zip");
        assertThat(zip.size()).isPositive();
        assertThat(index.byDisplayPath("deploy/legacy/static/js/app.js")).isPresent();
        assertThat(index.contains("static/js/app.js")).isTrue();
    }

    @Test
    void src가_없거나_밖이면_폴더_이름을_앞에_붙인다() throws IOException {
        DeployIndex alone = DeployIndex.scan(LEGACY, null);
        DeployIndex outside = DeployIndex.scan(LEGACY, SAMPLE.resolve("module-a-mvc"));

        assertThat(alone.prefix()).isEqualTo("legacy");
        assertThat(alone.files().get(1).displayPath()).isEqualTo("legacy/static/backup_20240115.zip");
        assertThat(outside.prefix()).isEqualTo("legacy");
    }

    @Test
    void 같은_폴더의_파일_경로와_nginx_설정_표시_경로() {
        DeployFile gz = new DeployFile("static/js/app.js.gz", 1, "x/static/js/app.js.gz");

        assertThat(gz.sibling("app.js")).isEqualTo("static/js/app.js");
        assertThat(new DeployFile("a.gz", 1, "x/a.gz").sibling("a")).isEqualTo("a");
        assertThat(DeployIndex.displayPath(LEGACY.resolve("nginx.conf"), SAMPLE))
                .isEqualTo("deploy/legacy/nginx.conf");
        assertThat(DeployIndex.displayPath(LEGACY.resolve("nginx.conf"), null)).isEqualTo("legacy/nginx.conf");
        assertThat(DeployIndex.empty().present()).isFalse();
    }
}
