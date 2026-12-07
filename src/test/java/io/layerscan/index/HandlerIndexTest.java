package io.layerscan.index;

import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.index.SourceIndex.HandlerInfo;
import io.layerscan.index.SourceIndex.ReturnPoint;
import io.layerscan.model.Alert;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** JavaSourceIndexer의 핸들러 정보(요청 경로·응답 본문·produces·return 문)와 CODE-002 Java 탐지 (JavaParser 필요). */
class HandlerIndexTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/handlers");
    private static final String DIR = "web/src/main/java/demo/web/";

    private static SourceIndex index() throws IOException {
        return new JavaSourceIndexer().index(ROOT);
    }

    private static HandlerInfo handler(SourceIndex index, String name) {
        return index.handlers().stream().filter(h -> h.method().name().equals(name)).findFirst().orElseThrow();
    }

    @Test
    void 클래스_매핑과_메서드_매핑을_이어_요청_경로를_만든다() throws IOException {
        SourceIndex index = index();

        assertThat(handler(index, "preview").requestPath()).isEqualTo("/item/preview");
        assertThat(handler(index, "trim").requestPath()).isEqualTo("/item/trim");     // path 속성
        assertThat(handler(index, "view").requestPath()).isEqualTo("/item/view");     // 단일 값
        assertThat(handler(index, "echo").requestPath()).isEqualTo("/api/echo");      // 클래스 매핑 없음, 배열 한 개
    }

    @Test
    void 리터럴이_아닌_경로는_모름_null() throws IOException {
        assertThat(handler(index(), "dynamic").requestPath()).isNull();
    }

    @Test
    void 매핑이_있는_컨트롤러_메서드만_핸들러다() throws IOException {
        SourceIndex index = index();

        assertThat(index.handlers()).extracting(h -> h.method().name())
                .containsExactlyInAnyOrder("preview", "trim", "dynamic", "view", "vo", "constant", "count", "echo");
    }

    @Test
    void 응답_본문_여부와_produces를_읽는다() throws IOException {
        SourceIndex index = index();

        assertThat(handler(index, "preview").responseBody()).isTrue();
        assertThat(handler(index, "preview").produces()).isEqualTo("text/html;charset=UTF-8");
        assertThat(handler(index, "trim").produces()).isNull();
        assertThat(handler(index, "view").responseBody()).isFalse();
        assertThat(handler(index, "echo").responseBody()).isTrue();                  // @RestController
        assertThat(handler(index, "echo").produces()).isEqualTo("application/json, text/plain");
        assertThat(handler(index, "vo").returnType()).isEqualTo("ItemVO");
    }

    @Test
    void return_문마다_쓴_파라미터와_가공_없이_나온_파라미터를_나눈다() throws IOException {
        SourceIndex index = index();

        assertThat(handler(index, "preview").returns())
                .containsExactly(new ReturnPoint(21, "\"<b>\" + q + \"</b>\"", List.of("q"), List.of("q")));
        assertThat(handler(index, "trim").returns())
                .containsExactly(new ReturnPoint(27, "q.trim()", List.of("q"), List.of()));
        assertThat(handler(index, "constant").returns())
                .containsExactly(new ReturnPoint(50, "\"OK\"", List.of(), List.of()));
        // 람다 안의 return은 메서드의 반환이 아니다
        assertThat(handler(index, "echo").returns())
                .containsExactly(new ReturnPoint(16, "text", List.of("text"), List.of("text")));
    }

    @Test
    void 픽스처에서_CODE_002_Java_경고는_파라미터를_넣은_문자열_반환에만_나온다() throws IOException {
        Path root = ROOT;
        ProjectIndex project = new ProjectIndex(root, index(), new MapperXmlIndex(List.of(), List.of(), 0, List.of()),
                new ModuleLocator(root));

        List<Alert> alerts = new ResponseBodyOutputDetector().detect(project);

        // view(뷰 이름)·vo(VO 반환)·constant(상수)·count(파라미터 없는 서비스 결과)는 없음
        assertThat(alerts).extracting(a -> a.location().display()).containsExactlyInAnyOrder(
                DIR + "EchoApi.java:16", DIR + "ItemController.java:21",
                DIR + "ItemController.java:27", DIR + "ItemController.java:33");
    }
}
