package io.layerscan.detect.code;

import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.HandlerInfo;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.index.SourceIndex.ReturnPoint;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** CODE-002 (Java @ResponseBody). 핸들러 색인을 손으로 짜서 본다 (실제 추출은 HandlerIndexTest, JavaParser 필요). */
class ResponseBodyOutputDetectorTest {

    private static final String FILE = "app/src/main/java/demo/web/ItemController.java";

    private static HandlerInfo handler(String name, boolean responseBody, String returnType, ReturnPoint... returns) {
        MethodInfo method = new MethodInfo("demo.web.ItemController", name,
                List.of(new ParamInfo("q", "java.lang.String", Map.of("RequestParam", "q"), 10)),
                Set.of("GetMapping"), FILE, 10, 20);
        return new HandlerInfo(method, "/item/" + name, responseBody, "text/html", returnType, List.of(returns));
    }

    private static ReturnPoint ret(int line, String text, List<String> params, List<String> direct) {
        return new ReturnPoint(line, text, params, direct);
    }

    private static ProjectIndex index(HandlerInfo... handlers) {
        Path root = Path.of("no-such-fake-root");
        return new ProjectIndex(root,
                new SourceIndex(List.of(), List.of(), List.of(), List.of(handlers), new SourceIndex.Stats(0, 0, 0, 0)),
                new MapperXmlIndex(List.of(), List.of(), 0, List.of()), new ModuleLocator(root));
    }

    @Test
    void 파라미터를_그대로_또는_연결해_반환하면_return_줄마다_CODE_002_경고() {
        List<Alert> alerts = new ResponseBodyOutputDetector().detect(index(
                handler("echo", true, "String", ret(12, "q", List.of("q"), List.of("q"))),
                handler("preview", true, "String",
                        ret(15, "\"<div>\" + q + \"</div>\"", List.of("q"), List.of("q")))));

        assertThat(alerts).extracting(a -> a.location().display())
                .containsExactly(FILE + ":12", FILE + ":15");
        Alert first = alerts.get(0);
        assertThat(first.source()).isEqualTo("builtin:CODE-002");
        assertThat(first.category()).isEqualTo(Category.XSS);
        assertThat(first.cwe()).isEqualTo("CWE-79");
        assertThat(first.message())
                .isEqualTo("@ResponseBody 메서드 ItemController.echo가 파라미터(q)를 넣은 문자열을 반환한다 (produces=text/html)");
    }

    @Test
    void CharSequence_반환과_가공된_파라미터도_경고는_낸다() {
        List<Alert> alerts = new ResponseBodyOutputDetector().detect(index(
                handler("seq", true, "CharSequence", ret(12, "q", List.of("q"), List.of("q"))),
                handler("trim", true, "String", ret(14, "q.trim()", List.of("q"), List.of()))));

        assertThat(alerts).hasSize(2);
    }

    @Test
    void VO_반환_상수_반환_파라미터_없는_서비스_결과_뷰_이름은_경고가_없다() {
        List<Alert> alerts = new ResponseBodyOutputDetector().detect(index(
                handler("vo", true, "ItemVO", ret(12, "itemService.find(q)", List.of("q"), List.of())),
                handler("constant", true, "String", ret(13, "\"OK\"", List.of(), List.of())),
                handler("service", true, "String", ret(14, "itemService.count()", List.of(), List.of())),
                handler("view", false, "String", ret(15, "\"item/view\" + q", List.of("q"), List.of("q")))));

        assertThat(alerts).isEmpty();
    }

    @Test
    void 경고에서_핸들러와_return_문을_되찾고_다른_출처는_되찾지_않는다() {
        ProjectIndex index = index(handler("echo", true, "String", ret(12, "q", List.of("q"), List.of("q"))));
        Alert alert = new ResponseBodyOutputDetector().detect(index).get(0);
        Alert jsp = new Alert("CODE-002:" + FILE + ":12:5", "builtin:CODE-002", Category.XSS, "CWE-79",
                new FileLocation(FILE, 12), "JSP 경고 id 형식", null);

        assertThat(ResponseBodyOutputDetector.refOf(alert, index.sources()))
                .hasValueSatisfying(ref -> assertThat(ref.handler().requestPath()).isEqualTo("/item/echo"));
        assertThat(ResponseBodyOutputDetector.refOf(jsp, index.sources())).isEmpty();
    }
}
