package io.layerscan.evidence;

import io.layerscan.cli.ScanRunner;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class OutputContextCollectorTest {

    private final OutputContextCollector collector = new OutputContextCollector();

    private Evidence evidenceFor(String jsp) {
        ProjectIndex index = JspFakes.index(jsp);
        List<Evidence> evidences = collector.collect(JspFakes.firstAlert(index), index);
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.OUTPUT_CONTEXT);
        return evidences.get(0);
    }

    @Test
    void script_문자열_안_출력은_RAISES_STRONG_FILE이고_script_시작_줄을_trace로_남긴다() {
        Evidence evidence = evidenceFor("<html>\n<script>\n  var t = '${param.title}';\n</script>");

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.scope()).isEqualTo(ContextScope.FILE);
        assertThat(evidence.summary())
                .isEqualTo("script 안 JS 문자열에 이스케이프 없이 출력 (<script> 블록(2행~) 안의 작은따옴표 문자열)");
        assertThat(evidence.location()).isEqualTo(new FileLocation(JspFakes.PATH, 3));
        assertThat(evidence.trace()).extracting(TraceStep::location)
                .containsExactly(new FileLocation(JspFakes.PATH, 2));
    }

    @Test
    void HTML_본문과_속성_출력도_RAISES_STRONG() {
        Evidence body = evidenceFor("<div>${param.a}</div>");
        Evidence attr = evidenceFor("<a href=\"${param.u}\">x</a>");

        assertThat(body.effect()).isEqualTo(Effect.RAISES);
        assertThat(body.summary()).isEqualTo("HTML 본문에 이스케이프 없이 출력");
        assertThat(body.trace()).isEmpty();
        assertThat(attr.summary()).startsWith("URL·이벤트 속성값에 이스케이프 없이 출력 (<a> 태그의 href 속성값)");
    }

    @Test
    void XSS가_아니거나_내장_탐지기_경고가_아니면_근거를_내지_않는다() {
        ProjectIndex index = JspFakes.index("<p>${param.a}</p>");
        Alert sqli = new Alert("x", "builtin:CODE-001", Category.SQLI, "CWE-89",
                new FileLocation(JspFakes.PATH, 1), "SQLI", null);
        Alert external = new Alert("semgrep-1", "sarif:semgrep", Category.XSS, "CWE-79",
                new FileLocation(JspFakes.PATH, 1), "외부 도구 경고", null);

        assertThat(collector.collect(sqli, index)).isEmpty();
        assertThat(collector.collect(external, index)).isEmpty();
    }

    private static Judgment judge(String jsp) {
        ProjectIndex index = JspFakes.index(jsp);
        return ScanRunner.standard(root -> index).judge(index).get(0);
    }

    @Test
    void HTML_주석_안_출력은_RAISES_WEAK이고_요청_값이어도_NEEDS_REVIEW_LOW() {
        Evidence evidence = evidenceFor("<!-- ${param.a} -->");
        Judgment judgment = judge("<!-- ${param.a} -->");

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.WEAK);
        assertThat(evidence.summary()).contains("HTML 주석").contains("-->");
        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.LOW);
    }

    @Test
    void escapeXml이_EL인_c_out은_RAISES_WEAK이고_NEEDS_REVIEW() {
        String jsp = "<p><c:out value=\"${param.a}\" escapeXml=\"${raw}\"/></p>";
        Evidence evidence = evidenceFor(jsp);

        assertThat(evidence.strength()).isEqualTo(Strength.WEAK);
        assertThat(evidence.summary()).isEqualTo("HTML 본문에 출력 - 이스케이프 여부를 정적으로 알 수 없음 (c:out escapeXml=\"${raw}\")");
        assertThat(judge(jsp).disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
    }

    @Test
    void escapeXml_false인_c_out에_요청_값이면_RAISES_STRONG이고_CONFIRMED() {
        String jsp = "<h2><c:out value=\"${param.title}\" escapeXml=\"false\"/></h2>";
        Evidence evidence = evidenceFor(jsp);

        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).isEqualTo("HTML 본문에 이스케이프 없이 출력 (c:out escapeXml=\"false\")");
        assertThat(judge(jsp).disposition()).isEqualTo(Disposition.CONFIRMED);
    }
}
