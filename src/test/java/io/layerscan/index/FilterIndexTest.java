package io.layerscan.index;

import io.layerscan.index.FilterIndex.Coverage;
import io.layerscan.index.FilterIndex.RegisteredFilter;
import io.layerscan.model.FileLocation;
import org.junit.jupiter.api.Test;
import org.xml.sax.SAXException;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FilterIndexTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/filters");
    private static final String APP_WEB_XML = "app/src/main/webapp/WEB-INF/web.xml";

    private static RegisteredFilter filter(FilterIndex index, String simpleName) {
        return index.filters().stream().filter(f -> simpleName.equals(f.simpleClassName())).findFirst().orElseThrow();
    }

    @Test
    void web_xml의_필터_이름과_클래스_매핑_여러_개와_url_pattern_여러_개를_잇는다() throws Exception {
        FilterIndex index = FilterIndex.scanWebXml(ROOT);

        RegisteredFilter xss = filter(index, "HtmlEscapeFilter");
        assertThat(xss.filterClass()).isEqualTo("demo.shop.web.HtmlEscapeFilter");
        assertThat(xss.urlPatterns()).containsExactly("/shop/*", "*.do", "/search");
        assertThat(xss.scopeUnknown()).isFalse();
        assertThat(xss.module()).isEqualTo("app");
        assertThat(xss.source()).isEqualTo(FilterIndex.Source.WEB_XML);
        assertThat(xss.location()).isEqualTo(new FileLocation(APP_WEB_XML, 15));
    }

    @Test
    void 매핑_없는_filter와_주석_처리된_filter_mapping은_등록이_아니다() throws Exception {
        FilterIndex index = FilterIndex.scanWebXml(ROOT);

        assertThat(index.inModule("app")).extracting(RegisteredFilter::simpleClassName)
                .containsExactly("HtmlEscapeFilter", "AuditFilter");
    }

    @Test
    void servlet_name_매핑은_범위_미확인() throws Exception {
        RegisteredFilter audit = filter(FilterIndex.scanWebXml(ROOT), "AuditFilter");

        assertThat(audit.urlPatterns()).isEmpty();
        assertThat(audit.scopeUnknown()).isTrue();
        assertThat(audit.location().line()).isEqualTo(30);
        assertThat(audit.coverage("/anything")).isEqualTo(Coverage.UNKNOWN);
    }

    @Test
    void 외부_엔티티는_풀리지_않고_클래스를_모르는_등록이_된다() throws Exception {
        // legacy/web.xml: <filter-class>&secret;</filter-class>, secret = 없는 file: 경로의 외부 엔티티
        FilterIndex index = FilterIndex.scanWebXml(ROOT);

        assertThat(index.failedInModule("legacy")).isEmpty();
        assertThat(index.inModule("legacy")).singleElement().satisfies(f -> {
            assertThat(f.filterClass()).isNull();
            assertThat(f.urlPatterns()).containsExactly("/*");
        });
        List<RegisteredFilter> inline = FilterIndex.parseWebXml("x.xml", String.join("\n",
                "<!DOCTYPE web-app [<!ENTITY e SYSTEM \"file:///etc/hostname\">]>",
                "<web-app><filter><filter-name>f</filter-name><filter-class>&e;</filter-class></filter>",
                "<filter-mapping><filter-name>f</filter-name><url-pattern>/*</url-pattern></filter-mapping></web-app>"),
                "m");
        assertThat(inline).singleElement().extracting(RegisteredFilter::filterClass).isNull();
    }

    @Test
    void Servlet_2_3_DOCTYPE이_있는_레거시_web_xml도_정상_색인한다() throws Exception {
        // 외부 DTD(http://java.sun.com/...)를 읽으려 했다면 오프라인·외부 접속이 막힌 환경에서 실패 목록에 들어간다
        FilterIndex index = FilterIndex.scanWebXml(ROOT);

        assertThat(index.failedInModule("servlet23")).isEmpty();
        assertThat(index.inModule("servlet23")).singleElement().satisfies(f -> {
            assertThat(f.filterClass()).isEqualTo("demo.legacy.web.EscapeFilter");
            assertThat(f.urlPatterns()).containsExactly("*.do");
        });
    }

    @Test
    void 내부_엔티티_폭탄은_오류로_막고_모듈과_함께_실패로_남긴다() throws Exception {
        FilterIndex index = FilterIndex.scanWebXml(ROOT);

        assertThat(index.inModule("bomb")).isEmpty();
        assertThat(index.failedInModule("bomb")).singleElement()
                .satisfies(f -> assertThat(f.path()).isEqualTo("bomb/src/main/webapp/WEB-INF/web.xml"));
        String bomb = "<!DOCTYPE w [<!ENTITY a \"aaaaaaaaaa\">"
                + "<!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">"
                + "<!ENTITY d \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\"><!ENTITY e \"&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;\">"
                + "<!ENTITY f \"&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY g \"&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;\">]>"
                + "<w>&g;</w>";
        assertThatThrownBy(() -> FilterIndex.parseWebXml("x.xml", bomb, "m")).isInstanceOf(SAXException.class);
    }

    @Test
    void 서블릿_규칙으로_요청_경로가_범위_안인지_맞춘다() throws Exception {
        RegisteredFilter xss = filter(FilterIndex.scanWebXml(ROOT), "HtmlEscapeFilter");

        assertThat(xss.coverage("/shop/item")).isEqualTo(Coverage.COVERED);
        assertThat(xss.coverage("/shop")).isEqualTo(Coverage.COVERED);
        assertThat(xss.coverage("/order/list.do")).isEqualTo(Coverage.COVERED);
        assertThat(xss.coverage("/search")).isEqualTo(Coverage.COVERED);
        assertThat(xss.coverage("/shopping")).isEqualTo(Coverage.NOT_COVERED);
        assertThat(xss.coverage("/search/more")).isEqualTo(Coverage.NOT_COVERED);
        assertThat(xss.coverage(null)).isEqualTo(Coverage.UNKNOWN);
    }

    @Test
    void 슬래시_별은_요청_경로를_몰라도_모든_경로를_덮는다() {
        RegisteredFilter all = new RegisteredFilter("app", "X", List.of("/*"), false,
                FilterIndex.Source.WEB_XML, new FileLocation(APP_WEB_XML, 1));

        assertThat(all.coverage(null)).isEqualTo(Coverage.COVERED);
        assertThat(all.coverage("/a/b")).isEqualTo(Coverage.COVERED);
    }

    @Test
    void 다른_출처의_등록을_더할_수_있다() throws Exception {
        RegisteredFilter boot = new RegisteredFilter("boot", "LoggingFilter", List.of("/*"), false,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN, new FileLocation("boot/WebConfig.java", 12));

        FilterIndex merged = FilterIndex.scanWebXml(ROOT).with(List.of(boot));

        assertThat(merged.inModule("boot")).containsExactly(boot);
        assertThat(merged.failedFiles()).hasSize(1);
    }
}
