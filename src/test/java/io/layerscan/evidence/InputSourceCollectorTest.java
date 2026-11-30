package io.layerscan.evidence;

import io.layerscan.index.ArgValue;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.TypeKind;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static io.layerscan.evidence.FakeIndex.param;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * 축 ① 입력 출처. 색인을 손으로 짜서 분류 규칙만 본다 (JavaParser 없이 실행됨).
 * 실제 소스를 파싱한 경로는 InputSourceFixtureTest에서 본다.
 */
class InputSourceCollectorTest {

    private static final String MAPPER = "demo.shop.ItemMapper";
    private static final String SERVICE = "demo.shop.ItemService";
    private static final String CONTROLLER = "demo.shop.ItemController";
    private static final String SORT_KIND = "demo.shop.SortKind";
    private static final Set<String> GET = Set.of("GetMapping");

    private final InputSourceCollector collector = new InputSourceCollector();

    /** Mapper 메서드 하나(@Param("value"))와 그 ${value}가 들어 있는 기본 색인. */
    private static FakeIndex base() {
        return new FakeIndex()
                .type(MAPPER, TypeKind.INTERFACE, "Mapper")
                .type(SERVICE, TypeKind.CLASS, "Service")
                .type(CONTROLLER, TypeKind.CLASS, "Controller")
                .type(SORT_KIND, TypeKind.ENUM)
                .dollar(MAPPER, "find", "value", 12);
    }

    private static MethodInfo mapperMethod(FakeIndex index) {
        return index.method(MAPPER, "find", Set.of(), 8, 8, param("value", "java.lang.String", 8, "Param=value"));
    }

    private Evidence collectOne(ProjectIndex index) {
        Alert alert = FakeIndex.alertAt(index, 12);
        List<Evidence> evidences = collector.collect(alert, index);
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.INPUT_SOURCE);
        return evidences.get(0);
    }

    private static ArgValue.Param passThrough(String name, int line) {
        return new ArgValue.Param(0, name, name, line);
    }

    // ------------------------------------------------------------ 잡아야 함

    @Test
    void 컨트롤러_RequestParam이_서비스를_그대로_거쳐_Mapper에_닿으면_RAISES_STRONG() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "search", Set.of(), 30, 32,
                param("keyword", "java.lang.String", 30));
        MethodInfo controller = index.method(CONTROLLER, "search", GET, 20, 25,
                param("keyword", "java.lang.String", 21, "RequestParam=kw"));
        index.call(service, mapper, 31, "itemMapper.find(keyword)", passThrough("keyword", 31))
                .call(controller, service, 23, "itemService.search(keyword)", passThrough("keyword", 23));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.scope()).isEqualTo(ContextScope.CALLERS);
        assertThat(evidence.location()).isEqualTo(new FileLocation("demo/shop/ItemController.java", 21));
        assertThat(evidence.summary()).contains("요청 파라미터 kw").contains("${value}").contains("호출부 2단계");
        assertThat(evidence.trace()).extracting(TraceStep::location).containsExactly(
                new FileLocation(FakeIndex.MAPPER_XML, 12),
                new FileLocation("demo/shop/ItemMapper.java", 8),
                new FileLocation("demo/shop/ItemService.java", 31),
                new FileLocation("demo/shop/ItemController.java", 23));
    }

    @Test
    void 어노테이션_없는_String_핸들러_파라미터도_요청_값으로_본다() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo controller = index.method(CONTROLLER, "list", Set.of("RequestMapping"), 20, 25,
                param("value", "String", 20));
        index.call(controller, mapper, 22, "itemMapper.find(value)", passThrough("value", 22));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.scope()).isEqualTo(ContextScope.FILE);
    }

    @Test
    void request_getParameter는_RAISES_STRONG() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "byRequest", Set.of(), 30, 34,
                param("request", "javax.servlet.http.HttpServletRequest", 30));
        index.call(service, mapper, 32, "itemMapper.find(request.getParameter(\"q\"))",
                new ArgValue.RequestParameter("q", "request.getParameter(\"q\")", 32));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).contains("요청 파라미터 q");
    }

    @Test
    void 호출부_2개_중_하나가_요청_파라미터면_RAISES() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo fromEnum = index.method(SERVICE, "sorted", Set.of(), 40, 44);
        MethodInfo fromRequest = index.method(CONTROLLER, "raw", GET, 20, 25,
                param("col", "java.lang.String", 20, "RequestParam=col"));
        index.call(fromEnum, mapper, 43, "itemMapper.find(col)",
                        new ArgValue.LocalVar("col", "java.lang.String",
                                List.of(new ArgValue.CallOnVar("kind", SORT_KIND, "column", "kind.column()", 42)),
                                "col", 43))
                .call(fromRequest, mapper, 22, "itemMapper.find(col)", passThrough("col", 22));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).contains("호출부 2개 중 하나");
        assertThat(evidence.trace()).hasSize(4);
    }

    // ------------------------------------------------------------ 오탐 함정

    @Test
    void enum_변수의_메서드_호출만_대입된_지역_변수는_LOWERS() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "sorted", Set.of(), 40, 46,
                param("sort", "java.lang.String", 40));
        index.call(service, mapper, 45, "itemMapper.find(col)",
                new ArgValue.LocalVar("col", "java.lang.String",
                        List.of(new ArgValue.CallOnVar("kind", SORT_KIND, "column", "kind.column()", 44)),
                        "col", 45));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.scope()).isEqualTo(ContextScope.FILE);
        assertThat(evidence.location()).isEqualTo(new FileLocation("demo/shop/ItemService.java", 44));
        assertThat(evidence.summary()).contains("enum 화이트리스트");
    }

    @Test
    void 모든_대입값이_리터럴인_지역_변수는_LOWERS_상수() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "byFlag", Set.of(), 40, 48,
                param("byName", "boolean", 40));
        index.call(service, mapper, 47, "itemMapper.find(col)",
                new ArgValue.LocalVar("col", "java.lang.String",
                        List.of(new ArgValue.Literal("\"PRICE\"", 41), new ArgValue.Literal("\"NAME\"", 43),
                                new ArgValue.Constant("DEFAULT_COLUMN", 45)),
                        "col", 47));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).contains("상수만").contains("col = \"PRICE\", \"NAME\", DEFAULT_COLUMN");
        assertThat(evidence.location()).isEqualTo(new FileLocation("demo/shop/ItemService.java", 41));
    }

    @Test
    void 리터럴과_요청_파라미터가_섞여_대입된_지역_변수는_RAISES() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "byRequest", Set.of(), 40, 48,
                param("request", "javax.servlet.http.HttpServletRequest", 40));
        index.call(service, mapper, 47, "itemMapper.find(col)",
                new ArgValue.LocalVar("col", "java.lang.String",
                        List.of(new ArgValue.Literal("\"NAME\"", 41),
                                new ArgValue.RequestParameter("sort", "request.getParameter(\"sort\")", 43)),
                        "col", 47));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).contains("요청 파라미터 sort").contains("대입값 2개 중 하나");
        assertThat(evidence.location()).isEqualTo(new FileLocation("demo/shop/ItemService.java", 43));
    }

    @Test
    void 선언_타입이_프로젝트_enum인_지역_변수는_LOWERS() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "byKind", Set.of(), 40, 46);
        index.call(service, mapper, 45, "itemMapper.find(kind)",
                new ArgValue.LocalVar("kind", SORT_KIND,
                        List.of(new ArgValue.Other("SortKind.valueOf(sort)", 44)), "kind", 45));

        assertThat(collectOne(index.build()).effect()).isEqualTo(Effect.LOWERS);
    }

    @Test
    void 리터럴_상수는_LOWERS() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "fixed", Set.of(), 40, 42);
        MethodInfo other = index.method(SERVICE, "fixedConst", Set.of(), 50, 52);
        index.call(service, mapper, 41, "itemMapper.find(\"ITEM\")", new ArgValue.Literal("\"ITEM\"", 41))
                .call(other, mapper, 51, "itemMapper.find(TABLE)", new ArgValue.Constant("TABLE", 51));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).contains("상수").contains("호출부 2개 모두");
    }

    @Test
    void 호출부_2개가_모두_enum이면_LOWERS() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo a = index.method(SERVICE, "a", Set.of(), 40, 44);
        MethodInfo b = index.method(SERVICE, "b", Set.of(), 50, 54);
        index.call(a, mapper, 43, "itemMapper.find(kind.column())",
                        new ArgValue.CallOnVar("kind", SORT_KIND, "column", "kind.column()", 43))
                .call(b, mapper, 53, "itemMapper.find(kind.column())",
                        new ArgValue.CallOnVar("kind", SORT_KIND, "column", "kind.column()", 53));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidence.trace()).hasSize(4);
    }

    @Test
    void 중간에_문자열을_연결하면_UNKNOWN이고_찾은_호출부는_trace에_남긴다() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo service = index.method(SERVICE, "recent", Set.of(), 30, 33,
                param("days", "java.lang.String", 30));
        MethodInfo controller = index.method(CONTROLLER, "recent", GET, 20, 25,
                param("days", "java.lang.String", 20, "RequestParam=days"));
        index.call(service, mapper, 32, "itemMapper.find(\"x\" + days)", new ArgValue.Other("\"x\" + days", 32))
                .call(controller, service, 22, "itemService.recent(days)", passThrough("days", 22));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.strength()).isEqualTo(Strength.WEAK);
        assertThat(evidence.summary()).contains("값이 가공되어 추적을 멈춤");
        assertThat(evidence.trace()).extracting(TraceStep::location)
                .contains(new FileLocation("demo/shop/ItemService.java", 32));
    }

    @Test
    void 호출부가_없으면_UNKNOWN() {
        FakeIndex index = base();
        mapperMethod(index);

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.summary()).contains("호출부를 찾지 못함");
        assertThat(evidence.trace()).hasSize(2);
    }

    @Test
    void 핸들러까지_4단계면_추적_한도를_넘어_UNKNOWN() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo c = index.method(SERVICE, "c", Set.of(), 60, 62, param("v", "java.lang.String", 60));
        MethodInfo b = index.method(SERVICE, "b", Set.of(), 50, 52, param("v", "java.lang.String", 50));
        MethodInfo a = index.method(SERVICE, "a", Set.of(), 40, 42, param("v", "java.lang.String", 40));
        MethodInfo controller = index.method(CONTROLLER, "deep", GET, 20, 25,
                param("v", "java.lang.String", 20, "RequestParam=v"));
        index.call(c, mapper, 61, "itemMapper.find(v)", passThrough("v", 61))
                .call(b, c, 51, "c(v)", passThrough("v", 51))
                .call(a, b, 41, "b(v)", passThrough("v", 41))
                .call(controller, a, 22, "itemService.a(v)", passThrough("v", 22));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.summary()).contains("추적 한도 3단계 초과");
        assertThat(evidence.scope()).isEqualTo(ContextScope.CALLERS);
    }

    @Test
    void 핸들러까지_3단계면_한도_안이라_RAISES() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo b = index.method(SERVICE, "b", Set.of(), 50, 52, param("v", "java.lang.String", 50));
        MethodInfo a = index.method(SERVICE, "a", Set.of(), 40, 42, param("v", "java.lang.String", 40));
        MethodInfo controller = index.method(CONTROLLER, "deep", GET, 20, 25,
                param("v", "java.lang.String", 20, "RequestParam=v"));
        index.call(b, mapper, 51, "itemMapper.find(v)", passThrough("v", 51))
                .call(a, b, 41, "b(v)", passThrough("v", 41))
                .call(controller, a, 22, "itemService.a(v)", passThrough("v", 22));

        Evidence evidence = collectOne(index.build());

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.summary()).contains("호출부 3단계");
    }

    @Test
    void 핸들러의_요청_값이_아닌_파라미터는_UNKNOWN() {
        FakeIndex index = base();
        MethodInfo mapper = mapperMethod(index);
        MethodInfo controller = index.method(CONTROLLER, "byForm", GET, 20, 25,
                param("form", "demo.shop.SearchForm", 20));
        index.call(controller, mapper, 22, "itemMapper.find(form)", passThrough("form", 22));

        assertThat(collectOne(index.build()).effect()).isEqualTo(Effect.UNKNOWN);
    }

    @Test
    void VO_속성과_Param_없는_파라미터는_범위_밖_UNKNOWN() {
        FakeIndex index = base().dollar(MAPPER, "findByVo", "item.name", 20).dollar(MAPPER, "noParam", "value", 30);
        index.method(MAPPER, "findByVo", Set.of(), 9, 9, param("item", "demo.shop.Item", 9));
        index.method(MAPPER, "noParam", Set.of(), 10, 10, param("value", "java.lang.String", 10));
        ProjectIndex built = index.build();

        Evidence vo = collector.collect(FakeIndex.alertAt(built, 20), built).get(0);
        Evidence noParam = collector.collect(FakeIndex.alertAt(built, 30), built).get(0);

        assertThat(vo.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(vo.summary()).contains("VO 속성 - 이번 범위 밖");
        assertThat(noParam.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(noParam.summary()).contains("VO 속성 - 이번 범위 밖");
    }

    @Test
    void SQLI가_아닌_경고에는_근거를_내지_않는다() {
        ProjectIndex index = base().build();
        Alert xss = new Alert("x", "builtin:CODE-002", Category.XSS, "CWE-79",
                new FileLocation(FakeIndex.MAPPER_XML, 12), "XSS", null);

        assertThat(collector.collect(xss, index)).isEmpty();
    }
}
