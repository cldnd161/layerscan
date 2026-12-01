package io.layerscan.evidence;

import io.layerscan.index.FilterIndex;
import io.layerscan.index.FilterIndex.RegisteredFilter;
import io.layerscan.index.OutputContext;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import io.layerscan.triage.XssRules;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** 축 ③ 중간 방어. 필터 색인과 경고의 출력 지점(요청 경로·맥락)을 손으로 정해 표의 각 행을 본다. */
class DefenseCollectorTest {

    private static final DefenseCatalog CATALOG = new DefenseCatalog(Set.of("demo.web.HtmlEscapeFilter"));
    private static final FileLocation WEB_XML = new FileLocation("app/src/main/webapp/WEB-INF/web.xml", 15);
    private static final RegisteredFilter XSS_SHOP = new RegisteredFilter("app", "demo.web.HtmlEscapeFilter",
            List.of("/shop/*"), false, FilterIndex.Source.WEB_XML, WEB_XML);
    private static final RegisteredFilter LOGGING = new RegisteredFilter("app", "demo.web.RequestLoggingFilter",
            List.of("/*"), false, FilterIndex.Source.FILTER_REGISTRATION_BEAN,
            new FileLocation("app/src/main/java/demo/web/WebConfig.java", 12));

    private static Alert xss(String module) {
        return new Alert("t-1", "test:manual", Category.XSS, "CWE-79",
                new FileLocation("app/src/main/java/demo/web/ItemController.java", 40), "출력", module);
    }

    private static ProjectIndex index(FilterIndex filters) {
        Path root = Path.of("no-such-fake-root");
        return new ProjectIndex(root, SourceIndex.empty(), new MapperXmlIndex(List.of(), List.of(), 0, List.of()),
                new ModuleLocator(root), JspIndex.empty(), filters);
    }

    private static Evidence collect(FilterIndex filters, Alert alert, String path, OutputContext context) {
        DefenseCollector collector = new DefenseCollector(CATALOG,
                List.of((a, i) -> Optional.of(new OutputSite(path, context))));
        List<Evidence> evidences = collector.collect(alert, index(filters));
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.DEFENSE);
        assertThat(evidences.get(0).scope()).isEqualTo(ContextScope.PROJECT_CONFIG);
        return evidences.get(0);
    }

    // ------------------------------------------------------------ 표 4행

    @Test
    void 행1_범위_안이고_HTML_본문이면_LOWERS_STRONG() {
        Evidence e = collect(new FilterIndex(List.of(XSS_SHOP), List.of()), xss("app"), "/shop/item",
                OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.LOWERS);
        assertThat(e.strength()).isEqualTo(Strength.STRONG);
        assertThat(e.summary()).isEqualTo("모듈 app에 XSS 필터 HtmlEscapeFilter 등록 ("
                + WEB_XML.display() + "), 범위 /shop/*");
        assertThat(e.location()).isEqualTo(WEB_XML);
    }

    @Test
    void 행2_범위_안이어도_script_맥락이면_LOWERS_WEAK() {
        Evidence e = collect(new FilterIndex(List.of(XSS_SHOP), List.of()), xss("app"), "/shop/item",
                OutputContext.SCRIPT_STRING);

        assertThat(e.effect()).isEqualTo(Effect.LOWERS);
        assertThat(e.strength()).isEqualTo(Strength.WEAK);
        assertThat(e.summary()).contains("맥락에 맞지 않을 수 있는 방어 (script 안 JS 문자열)");
    }

    @Test
    void 행3_요청_경로를_모르면_UNKNOWN_WEAK() {
        Evidence e = collect(new FilterIndex(List.of(XSS_SHOP), List.of()), xss("app"), null, OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(e.strength()).isEqualTo(Strength.WEAK);
        assertThat(e.summary()).isEqualTo(
                "필터 HtmlEscapeFilter 등록됨 (범위 /shop/*), 이 경고의 요청 경로가 범위 안인지 확인 안 됨");
    }

    @Test
    void 행4_목록에_없는_로깅_필터만_있으면_RAISES_WEAK() {
        Evidence e = collect(new FilterIndex(List.of(LOGGING), List.of()), xss("app"), "/shop/item",
                OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.strength()).isEqualTo(Strength.WEAK);
        assertThat(e.summary()).startsWith("모듈 app에서 XSS 필터 등록 확인 안 됨 (web.xml·FilterRegistrationBean 확인)")
                .contains("RequestLoggingFilter)는 방어 목록에 없음");
    }

    // ------------------------------------------------------------ 이름 비교 (11/30 검수 질문 2)

    @Test
    void FQCN으로_일치하면_STRONG이고_클래스_이름만_일치하면_WEAK이고_5행() {
        RegisteredFilter simpleOnly = new RegisteredFilter("app", "HtmlEscapeFilter", List.of("/shop/*"), false,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN, new FileLocation("app/src/main/java/demo/web/WebConfig.java", 20));
        Alert alert = xss("app");

        Evidence qualified = collect(new FilterIndex(List.of(XSS_SHOP), List.of()), alert, "/shop/item",
                OutputContext.HTML_BODY);
        Evidence simple = collect(new FilterIndex(List.of(simpleOnly), List.of()), alert, "/shop/item",
                OutputContext.HTML_BODY);

        assertThat(qualified.strength()).isEqualTo(Strength.STRONG);
        assertThat(simple.effect()).isEqualTo(Effect.LOWERS);
        assertThat(simple.strength()).isEqualTo(Strength.WEAK);
        assertThat(simple.summary()).endsWith("범위 /shop/* (클래스 이름만 일치)");
        List<Evidence> evidences = List.of(
                new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG, "요청 값", alert.location(),
                        ContextScope.LINE, List.of()),
                new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG, "HTML 본문", alert.location(),
                        ContextScope.FILE, List.of()),
                simple);
        assertThat(new XssRules().decide(evidences).rule()).isEqualTo("5");
    }

    @Test
    void 범위를_덮는_등록이_여럿이면_FQCN으로_확인한_것을_쓴다() {
        RegisteredFilter simpleOnly = new RegisteredFilter("app", "HtmlEscapeFilter", List.of("/*"), false,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN, new FileLocation("app/src/main/java/demo/web/WebConfig.java", 20));

        Evidence e = collect(new FilterIndex(List.of(simpleOnly, XSS_SHOP), List.of()), xss("app"), "/shop/item",
                OutputContext.HTML_BODY);

        assertThat(e.strength()).isEqualTo(Strength.STRONG);
        assertThat(e.location()).isEqualTo(WEB_XML);
    }

    // ------------------------------------------------------------ 그 밖의 경우

    @Test
    void 슬래시_별_XSS_필터는_요청_경로를_몰라도_HTML_본문이면_LOWERS_STRONG() {
        RegisteredFilter all = new RegisteredFilter("app", "demo.web.HtmlEscapeFilter", List.of("/*"), false,
                FilterIndex.Source.WEB_XML, WEB_XML);

        Evidence e = collect(new FilterIndex(List.of(all), List.of()), xss("app"), null, OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.LOWERS);
        assertThat(e.strength()).isEqualTo(Strength.STRONG);
    }

    @Test
    void 요청_경로가_범위_밖이면_RAISES_WEAK() {
        Evidence e = collect(new FilterIndex(List.of(XSS_SHOP), List.of()), xss("app"), "/notice/view",
                OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.summary()).contains("요청 경로 /notice/view는 범위 밖");
    }

    @Test
    void 다른_모듈의_XSS_필터는_이_모듈의_방어가_아니다() {
        Evidence e = collect(new FilterIndex(List.of(XSS_SHOP), List.of()), xss("other"), "/shop/item",
                OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
    }

    @Test
    void web_xml을_읽지_못했거나_모듈을_모르면_RAISES가_아닌_UNKNOWN() {
        FilterIndex failed = new FilterIndex(List.of(),
                List.of(new FilterIndex.FailedFile("app/src/main/webapp/WEB-INF/web.xml", "app")));

        assertThat(collect(failed, xss("app"), "/shop/item", OutputContext.HTML_BODY).effect())
                .isEqualTo(Effect.UNKNOWN);
        assertThat(collect(FilterIndex.empty(), xss(null), "/shop/item", OutputContext.HTML_BODY).effect())
                .isEqualTo(Effect.UNKNOWN);
    }

    @Test
    void 클래스를_모르는_필터_등록만_있으면_RAISES가_아닌_UNKNOWN() {
        // 예: 레거시 web.xml의 filter-class가 풀리지 않은 외부 엔티티였던 경우
        RegisteredFilter unknownClass = new RegisteredFilter("app", null, List.of("/*"), false,
                FilterIndex.Source.WEB_XML, WEB_XML);

        Evidence e = collect(new FilterIndex(List.of(unknownClass), List.of()), xss("app"), "/shop/item",
                OutputContext.HTML_BODY);

        assertThat(e.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(e.summary()).contains("클래스를 확인하지 못한 필터 등록");
    }

    @Test
    void SQLI_경고에는_XSS_필터_근거를_붙이지_않는다() {
        Alert sqli = new Alert("t-2", "builtin:CODE-001", Category.SQLI, "CWE-89",
                new FileLocation("app/src/main/resources/mapper/ItemMapper.xml", 8), "SQL", "app");
        DefenseCollector collector = new DefenseCollector(CATALOG, List.of());

        assertThat(collector.collect(sqli, index(new FilterIndex(List.of(XSS_SHOP), List.of())))).isEmpty();
    }
}
