package io.layerscan;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** 저장소 파일 확인 (12/3 P5-a): 버전 상수와 .gitattributes. 테스트는 저장소 루트에서 돈다. */
class ProjectFilesTest {

    @Test
    void 버전_상수는_build_gradle_kts의_version과_같다() throws Exception {
        List<String> lines = Files.readAllLines(Path.of("build.gradle.kts"), StandardCharsets.UTF_8);

        assertThat(lines).contains("version = \"" + LayerscanVersion.VALUE + "\"");
    }

    @Test
    void 공개판은_SNAPSHOT이_아니고_LICENSE는_MIT이며_README가_가리킨다() throws Exception {
        List<String> license = Files.readAllLines(Path.of("LICENSE"), StandardCharsets.UTF_8);
        String readme = Files.readString(Path.of("README.md"), StandardCharsets.UTF_8);

        assertThat(LayerscanVersion.VALUE).isEqualTo("0.1.0");
        assertThat(license.get(0)).isEqualTo("MIT License");
        assertThat(license.get(2)).isEqualTo("Copyright (c) 2026 Chi Woong Lee");
        assertThat(readme).contains("MIT. See [LICENSE](LICENSE).").doesNotContain("TBD");
        // 함정: 줄 끝이 CRLF면 .gitattributes(eol=lf)와 어긋난다
        assertThat(Files.readString(Path.of("LICENSE"), StandardCharsets.UTF_8)).doesNotContain("\r");
    }

    @Test
    void gitattributes가_있고_배포_샘플의_zip_gz는_binary다() throws Exception {
        List<String> lines = Files.readAllLines(Path.of(".gitattributes"), StandardCharsets.UTF_8);

        assertThat(lines).containsExactly(
                "* text=auto eol=lf",
                "*.bat text eol=crlf",
                "*.cmd text eol=crlf",
                "*.zip binary",
                "*.gz binary",
                "*.jar binary",
                "*.war binary",
                "*.png binary");
        // 함정: zip·gz가 text로 잡히면 줄바꿈 변환으로 세트 5 파일이 깨진다
        assertThat(lines).noneMatch(l -> l.matches("\\*\\.(zip|gz)\\s+text.*"));
    }
}
