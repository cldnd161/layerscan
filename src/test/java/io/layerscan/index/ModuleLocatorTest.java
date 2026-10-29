package io.layerscan.index;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class ModuleLocatorTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/modules");

    @Test
    void 가장_가까운_빌드_파일_폴더를_모듈로_본다() {
        ModuleLocator modules = new ModuleLocator(ROOT);

        assertThat(modules.moduleOf("app/src/main/resources/mapper/ItemMapper.xml")).isEqualTo("app");
        assertThat(modules.moduleOf("app/sub/src/main/java/demo/A.java")).isEqualTo("app/sub");
    }

    @Test
    void 빌드_파일이_없으면_null이고_src_밖으로_올라가지_않는다() {
        // fixtures 위쪽(layerscan 루트)에는 build.gradle.kts가 있지만, --src 밖이므로 보지 않아야 한다.
        ModuleLocator modules = new ModuleLocator(ROOT);

        assertThat(modules.moduleOf("loose/LooseMapper.xml")).isNull();
    }
}
