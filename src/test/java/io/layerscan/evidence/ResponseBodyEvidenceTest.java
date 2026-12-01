package io.layerscan.evidence;

import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.OutputContext;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.HandlerInfo;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.index.SourceIndex.ReturnPoint;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** @ResponseBody 문자열 반환의 ① 입력 출처·② 출력 맥락·OutputSite (핸들러 색인을 손으로 짬). */
class ResponseBodyEvidenceTest {

    private static final String FILE = "app/src/main/java/demo/web/ItemController.java";

    private static ProjectIndex index(String produces, List<ParamInfo> params, ReturnPoint point) {
        MethodInfo method = new MethodInfo("demo.web.ItemController", "show", params, Set.of("GetMapping"),
                FILE, 10, 20);
        HandlerInfo handler = new HandlerInfo(method, "/item/show", true, produces, "String", List.of(point));
        Path root = Path.of("no-such-fake-root");
        return new ProjectIndex(root,
                new SourceIndex(List.of(), List.of(method), List.of(), List.of(handler), new SourceIndex.Stats(0, 0, 0, 0)),
                new MapperXmlIndex(List.of(), List.of(), 0, List.of()), new ModuleLocator(root));
    }

    private static final List<ParamInfo> REQUEST_PARAM =
            List.of(new ParamInfo("name", "java.lang.String", Map.of("RequestParam", "name"), 11));
    private static final ReturnPoint DIRECT = new ReturnPoint(12, "\"<div>\" + name + \"</div>\"",
            List.of("name"), List.of("name"));

    private static Evidence one(List<Evidence> evidences, Axis axis) {
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(axis);
        return evidences.get(0);
    }

    private static Evidence output(String produces) {
        ProjectIndex index = index(produces, REQUEST_PARAM, DIRECT);
        Alert alert = new ResponseBodyOutputDetector().detect(index).get(0);
        return one(new OutputContextCollector().collect(alert, index), Axis.OUTPUT_CONTEXT);
    }

    private static Evidence input(List<ParamInfo> params, ReturnPoint point) {
        ProjectIndex index = index("text/html", params, point);
        Alert alert = new ResponseBodyOutputDetector().detect(index).get(0);
        return one(new InputSourceCollector().collect(alert, index), Axis.INPUT_SOURCE);
    }

    // ------------------------------------------------------------ ② produces 표 3행

    @Test
    void produces_text_html이면_RAISES_STRONG() {
        Evidence e = output("text/html;charset=UTF-8");

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.strength()).isEqualTo(Strength.STRONG);
        assertThat(e.summary()).isEqualTo("HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력");
        assertThat(e.scope()).isEqualTo(ContextScope.FILE);
    }

    @Test
    void produces가_json_plain_xml만이면_LOWERS_STRONG() {
        Evidence e = output("application/json, text/plain");

        assertThat(e.effect()).isEqualTo(Effect.LOWERS);
        assertThat(e.strength()).isEqualTo(Strength.STRONG);
        assertThat(e.summary()).isEqualTo("응답이 HTML이 아님(produces=application/json, text/plain)");
    }

    @Test
    void produces가_없으면_RAISES_WEAK() {
        Evidence e = output(null);

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.strength()).isEqualTo(Strength.WEAK);
        assertThat(e.summary()).isEqualTo("produces가 없어 Content-Type이 요청의 Accept에 따라 정해질 수 있음");
    }

    @Test
    void produces를_출력_맥락으로_바꾼다() {
        assertThat(OutputSite.contextOf("text/html")).isEqualTo(OutputContext.HTML_BODY);
        assertThat(OutputSite.contextOf("application/json, text/html")).isEqualTo(OutputContext.HTML_BODY);
        assertThat(OutputSite.contextOf("application/xml;charset=UTF-8")).isEqualTo(OutputContext.NON_HTML);
        assertThat(OutputSite.contextOf("text/csv")).isEqualTo(OutputContext.UNKNOWN);
        assertThat(OutputSite.contextOf(null)).isEqualTo(OutputContext.UNKNOWN);
    }

    @Test
    void Java_Resolver는_핸들러_경로와_produces_맥락을_돌려준다() {
        ProjectIndex index = index("text/html", REQUEST_PARAM, DIRECT);
        Alert alert = new ResponseBodyOutputDetector().detect(index).get(0);

        assertThat(OutputSite.java().resolve(alert, index))
                .contains(new OutputSite("/item/show", OutputContext.HTML_BODY));
        assertThat(OutputSite.jsp().resolve(alert, index)).isEmpty();
    }

    // ------------------------------------------------------------ ① Java

    @Test
    void RequestParam_파라미터가_그대로_들어가면_RAISES_STRONG_LINE() {
        Evidence e = input(REQUEST_PARAM, DIRECT);

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.strength()).isEqualTo(Strength.STRONG);
        assertThat(e.scope()).isEqualTo(ContextScope.LINE);
        assertThat(e.summary()).isEqualTo("요청 값 name");
    }

    @Test
    void 어노테이션_없는_String_파라미터도_RAISES_STRONG() {
        Evidence e = input(List.of(new ParamInfo("text", "java.lang.String", Map.of(), 11)),
                new ReturnPoint(12, "text", List.of("text"), List.of("text")));

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.summary()).isEqualTo("요청 값 text (어노테이션 없는 바인딩)");
    }

    @Test
    void 메서드_안에서_가공한_값은_UNKNOWN() {
        Evidence e = input(REQUEST_PARAM, new ReturnPoint(12, "name.trim()", List.of("name"), List.of()));

        assertThat(e.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(e.strength()).isEqualTo(Strength.WEAK);
        assertThat(e.summary()).isEqualTo("값이 가공되어 추적을 멈춤 (name.trim())");
    }

    @Test
    void 요청_값인지_알_수_없는_파라미터는_UNKNOWN() {
        Evidence e = input(List.of(new ParamInfo("form", "demo.web.SearchForm", Map.of("ModelAttribute", ""), 11)),
                new ReturnPoint(12, "\"\" + form", List.of("form"), List.of("form")));

        assertThat(e.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(e.summary()).contains("요청 값인지 알 수 없는 파라미터 (form)");
    }
}
