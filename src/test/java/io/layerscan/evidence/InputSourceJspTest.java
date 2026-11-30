package io.layerscan.evidence;

import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** 축 ① 입력 출처 - XSS JSP 출력 지점. 그 줄의 EL·식 모양만 본다. */
class InputSourceJspTest {

    private final InputSourceCollector collector = new InputSourceCollector();

    private Evidence evidenceFor(String jsp) {
        ProjectIndex index = JspFakes.index(jsp);
        List<Evidence> evidences = collector.collect(JspFakes.firstAlert(index), index);
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.INPUT_SOURCE);
        assertThat(evidences.get(0).scope()).isEqualTo(ContextScope.LINE);
        return evidences.get(0);
    }

    @Test
    void param_x는_요청_값_RAISES_STRONG_LINE() {
        Evidence evidence = evidenceFor("<div>\n${param.title}</div>");

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.summary()).isEqualTo("요청 값 param.title (요청 파라미터 title)");
        assertThat(evidence.location()).isEqualTo(new FileLocation(JspFakes.PATH, 2));
    }

    @Test
    void 헤더_쿠키_대괄호_표기도_요청_값() {
        assertThat(evidenceFor("<p>${header['User-Agent']}</p>").summary()).contains("요청 헤더 User-Agent");
        assertThat(evidenceFor("<p>${cookie.sid}</p>").effect()).isEqualTo(Effect.RAISES);
        assertThat(evidenceFor("<p>${paramValues.tag}</p>").effect()).isEqualTo(Effect.RAISES);
    }

    @Test
    void 스크립틀릿의_request_getParameter도_요청_값() {
        Evidence evidence = evidenceFor("<p><%= request.getParameter(\"q\") %></p>");

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.summary()).contains("요청 파라미터 q");
    }

    @Test
    void 리터럴만_있으면_LOWERS_상수() {
        assertThat(evidenceFor("<p>${'안내'}</p>").effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidenceFor("<p>${10}</p>").effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidenceFor("<p><%= \"고정\" %></p>").effect()).isEqualTo(Effect.LOWERS);
    }

    @Test
    void 모델_속성은_UNKNOWN_WEAK_컨트롤러_추적은_범위_밖() {
        Evidence evidence = evidenceFor("<p>${notice.title}</p>");

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.strength()).isEqualTo(Strength.WEAK);
        assertThat(evidence.summary()).isEqualTo("모델 속성 - 컨트롤러 추적은 이번 범위 밖 (notice.title)");
    }

    @Test
    void 요청_값이_식_일부로만_들어가면_요청_값으로_단정하지_않는다() {
        assertThat(evidenceFor("<p>${empty param.x ? '없음' : param.x}</p>").effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidenceFor("<p>${fn:length(param.x)}</p>").effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidenceFor("<p><%= user.getName() %></p>").effect()).isEqualTo(Effect.UNKNOWN);
    }

    @Test
    void 내장_탐지기가_아닌_XSS_경고에는_근거를_내지_않는다() {
        ProjectIndex index = JspFakes.index("<p>${param.a}</p>");
        Alert external = new Alert("semgrep-1", "sarif:semgrep", Category.XSS, "CWE-79",
                new FileLocation(JspFakes.PATH, 1), "외부 도구 경고", null);

        assertThat(collector.collect(external, index)).isEmpty();
    }
}
