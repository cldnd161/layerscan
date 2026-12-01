package io.layerscan.index;

import io.layerscan.index.JspIndex.Kind;
import io.layerscan.index.JspIndex.OutputPoint;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class JspIndexTest {

    private static final Path FIXTURES = Path.of("src/test/resources/fixtures/jsp");

    private static List<OutputPoint> points() throws Exception {
        return JspIndex.scan(FIXTURES).points();
    }

    private static List<OutputPoint> parse(String jsp) {
        return JspIndex.parse("t.jsp", jsp);
    }

    @Test
    void 템플릿_EL과_스크립틀릿_출력을_줄과_맥락_5종으로_기록한다() throws Exception {
        assertThat(points())
                .extracting(OutputPoint::line, OutputPoint::raw, OutputPoint::context)
                .containsExactly(
                        tuple(5, "${param.oldTitle}", OutputContext.HTML_COMMENT),
                        tuple(8, "${param.title}", OutputContext.HTML_BODY),
                        tuple(11, "${param.keyword}", OutputContext.SCRIPT_STRING),
                        tuple(12, "${param.page}", OutputContext.SCRIPT_CODE),
                        tuple(14, "${param.mode}", OutputContext.SCRIPT_STRING),
                        tuple(18, "${param.cssClass}", OutputContext.HTML_ATTR),
                        tuple(18, "${param.body}", OutputContext.HTML_BODY),
                        tuple(19, "${param.no}", OutputContext.URL_OR_EVENT_ATTR),
                        tuple(19, "${param.target}", OutputContext.URL_OR_EVENT_ATTR),
                        tuple(23, "<%= request.getParameter(\"raw\") %>", OutputContext.HTML_BODY),
                        tuple(24, "${param.inline}", OutputContext.SCRIPT_STRING),
                        tuple(24, "${param.after}", OutputContext.HTML_BODY),
                        tuple(26, "${item.name}", OutputContext.HTML_BODY));
    }

    @Test
    void EL과_식의_안쪽_원문과_종류와_열을_기록한다() throws Exception {
        List<OutputPoint> points = points();

        OutputPoint body = points.stream().filter(p -> p.raw().equals("${param.body}")).findFirst().orElseThrow();
        OutputPoint raw = points.stream().filter(p -> p.kind() == Kind.EXPRESSION).findFirst().orElseThrow();
        assertThat(body.expression()).isEqualTo("param.body");
        assertThat(body.column()).isEqualTo(32);
        assertThat(raw.expression()).isEqualTo("request.getParameter(\"raw\")");
        assertThat(points.stream().filter(p -> p.line() == 18)).extracting(OutputPoint::column).doesNotHaveDuplicates();
    }

    @Test
    void JSTL_태그_속성_escapeXml_JSP_주석_지시자_이스케이프한_EL은_출력_지점이_아니다() throws Exception {
        assertThat(points()).extracting(OutputPoint::raw).noneMatch(raw ->
                raw.contains("param.memo")          // JSP 주석
                        || raw.contains("param.safe")       // <c:out value>
                        || raw.contains("param.flag")       // <c:if test>
                        || raw.contains("escapeXml")        // ${fn:escapeXml(...)}
                        || raw.contains("param.literal")    // \${...}
                        || raw.equals("${items}"));         // <c:forEach items>
        // 21행의 <input value="<c:out value='${param.keyword}'/>">는 속성값 안의 JSTL 태그다
        assertThat(points()).noneMatch(p -> p.line() == 21 || p.line() == 20 || p.line() == 22);
        assertThat(points()).noneMatch(p -> p.line() <= 4);
    }

    @Test
    void 여러_줄_script_블록과_같은_줄에서_열고_닫는_script를_구분한다() throws Exception {
        List<OutputPoint> points = points();

        assertThat(points).filteredOn(p -> p.line() == 11).singleElement()
                .satisfies(p -> {
                    assertThat(p.contextLine()).isEqualTo(10);
                    assertThat(p.detail()).isEqualTo("<script> 블록(10행~) 안의 작은따옴표 문자열");
                });
        // 24행: 같은 줄의 </script> 뒤 <span> 안은 다시 HTML 본문이다
        assertThat(points).filteredOn(p -> p.line() == 24).extracting(OutputPoint::context)
                .containsExactly(OutputContext.SCRIPT_STRING, OutputContext.HTML_BODY);
    }

    @Test
    void script_src_다음_줄은_블록_밖이다() {
        List<OutputPoint> points = parse("<script src=\"/a.js\"></script>\n<p>${param.x}</p>\n");

        assertThat(points).singleElement().satisfies(p -> {
            assertThat(p.line()).isEqualTo(2);
            assertThat(p.context()).isEqualTo(OutputContext.HTML_BODY);
        });
    }

    @Test
    void JS_주석_안의_따옴표에_속지_않는다() {
        List<OutputPoint> points = parse("<script>\n// it's a note\nvar a = ${param.a};\n/* \"x */ var b = '${param.b}';\n</script>");

        assertThat(points).extracting(OutputPoint::context)
                .containsExactly(OutputContext.SCRIPT_CODE, OutputContext.SCRIPT_STRING);
    }

    @Test
    void 속성값_안의_JSTL_태그는_건너뛰고_같은_속성의_EL은_잡는다() {
        List<OutputPoint> points = parse(
                "<a href=\"<c:url value='/list'><c:param name='q' value='${param.q}'/></c:url>&page=${param.page}\">x</a>");

        assertThat(points).singleElement().satisfies(p -> {
            assertThat(p.raw()).isEqualTo("${param.page}");
            assertThat(p.context()).isEqualTo(OutputContext.URL_OR_EVENT_ATTR);
            assertThat(p.detail()).isEqualTo("<a> 태그의 href 속성값");
        });
    }

    @Test
    void 태그_안의_속성값이_아닌_EL도_속성_맥락이다() {
        assertThat(parse("<input type=\"checkbox\" ${param.checked}>")).singleElement()
                .extracting(OutputPoint::context).isEqualTo(OutputContext.HTML_ATTR);
    }

    // ------------------------------------------------------------ c:out escapeXml (11/2 검수 제안 1)

    @Test
    void c_out_escapeXml_false는_value의_EL을_출력_지점으로_기록한다() {
        List<OutputPoint> points = parse(String.join("\n",
                "<h2><c:out value=\"${param.a}\" escapeXml=\"false\"/></h2>",
                "<h2><c:out value='${param.b}' escapeXml='false'/></h2>",
                "<h2><c:out escapeXml=\"FALSE\" value=\"${param.c}\"/></h2>",
                "<script>var d = '<c:out value=\"${param.d}\" escapeXml=\"false\"/>';</script>",
                "<input value=\"<c:out value='${param.e}' escapeXml='false'/>\">"));

        assertThat(points)
                .extracting(OutputPoint::line, OutputPoint::raw, OutputPoint::context, OutputPoint::dynamicEscape)
                .containsExactly(
                        tuple(1, "${param.a}", OutputContext.HTML_BODY, false),
                        tuple(2, "${param.b}", OutputContext.HTML_BODY, false),
                        tuple(3, "${param.c}", OutputContext.HTML_BODY, false),
                        tuple(4, "${param.d}", OutputContext.SCRIPT_STRING, false),
                        tuple(5, "${param.e}", OutputContext.HTML_ATTR, false));
        assertThat(points.get(0).detail()).isEqualTo("c:out escapeXml=\"false\"");
        assertThat(points.get(3).detail()).startsWith("<script> 블록(4행~) 안의 작은따옴표 문자열, c:out escapeXml");
    }

    @Test
    void c_out_기본값_escapeXml_true_다른_태그의_escapeXml_false는_출력_지점이_아니다() {
        List<OutputPoint> points = parse(String.join("\n",
                "<p><c:out value=\"${param.a}\" escapeXml=\"true\"/></p>",
                "<p><c:out value=\"${param.b}\"/></p>",
                "<a href=\"<c:url value='${param.c}' escapeXml='false'/>\">x</a>",
                "<c:set var=\"x\" value=\"${param.d}\" escapeXml=\"false\"/>"));

        assertThat(points).isEmpty();
    }

    @Test
    void escapeXml_값이_EL이면_이스케이프_여부를_알_수_없는_출력_지점() {
        List<OutputPoint> points = parse("<p><c:out value=\"${param.a}\" escapeXml=\"${raw}\"/></p>");

        assertThat(points).singleElement().satisfies(p -> {
            assertThat(p.raw()).isEqualTo("${param.a}");
            assertThat(p.dynamicEscape()).isTrue();
            assertThat(p.detail()).isEqualTo("c:out escapeXml=\"${raw}\"");
        });
    }

    // ------------------------------------------------------------ HTML 주석 (11/2 검수 제안 2)

    @Test
    void HTML_주석_안의_EL은_HTML_COMMENT_맥락이고_JSP_주석_안의_EL은_출력_지점이_아니다() {
        List<OutputPoint> points = parse(String.join("\n",
                "<!-- 작성자: ${param.author}",
                "     <c:out value=\"${param.x}\"/> -->",
                "<%-- ${param.hidden} --%>",
                "<p>${param.after}</p>"));

        assertThat(points).extracting(OutputPoint::line, OutputPoint::raw, OutputPoint::context)
                .containsExactly(
                        tuple(1, "${param.author}", OutputContext.HTML_COMMENT),
                        tuple(4, "${param.after}", OutputContext.HTML_BODY));
    }

    // ------------------------------------------------------------ </script 처리 (11/2 검수 결정 4)

    @Test
    void JS_문자열_안의_닫는_script_태그에서_블록이_끝나고_뒤는_HTML_본문이다() {
        List<OutputPoint> points = parse("<script>var s = '</script><p>${param.x}</p>';</script>");

        assertThat(points).singleElement().satisfies(p -> {
            assertThat(p.raw()).isEqualTo("${param.x}");
            assertThat(p.context()).isEqualTo(OutputContext.HTML_BODY);
        });
    }
}
