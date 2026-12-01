package io.layerscan.evidence;

import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.index.OutputContext;
import io.layerscan.index.JspIndex;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Location;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;

import java.util.List;
import java.util.Optional;

/**
 * 축 ② 출력 맥락 (XSS만). JSP 출력 지점의 맥락(HTML 본문·속성·script)과 @ResponseBody 문자열 반환의 produces를 근거로 낸다.
 *
 * <p>JSP 템플릿의 출력 지점은 모두 HTML로 해석되는 위치라서 지금은 RAISES뿐이다.
 * 대부분 STRONG이고, 아래 두 경우만 WEAK다 (→ XSS 규칙 5, 사람 확인).</p>
 * <ul>
 *   <li>HTML 주석 안: 값에 {@code -->}가 들어가야 빠져나온다</li>
 *   <li>c:out의 escapeXml 값이 EL: 이스케이프 여부를 정적으로 알 수 없다</li>
 * </ul>
 * <p>
 * {@code @ResponseBody}는 produces가 text/html이면 RAISES / STRONG, json·plain·xml만이면 LOWERS / STRONG, 없으면 RAISES / WEAK다.
 * scope는 FILE이다 (script 블록 안인지 판단하려고 파일 앞부분을 본다).</p>
 */
public final class OutputContextCollector implements EvidenceCollector {

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        if (alert.category() != Category.XSS) {
            return List.of();
        }
        Optional<JspIndex.OutputPoint> jsp = JspOutputDetector.refOf(alert, index.jsps());
        if (jsp.isPresent()) {
            return List.of(evidence(jsp.get()));
        }
        return ResponseBodyOutputDetector.refOf(alert, index.sources())
                .map(ref -> List.of(responseBody(alert, ref.handler().produces())))
                .orElse(List.of());
    }

    /**
     * {@code @ResponseBody} 문자열 반환: produces로 응답이 HTML인지 본다.
     * produces가 없으면 Spring의 문자열 변환기(StringHttpMessageConverter)는 모든 미디어 타입을 지원하므로
     * 브라우저의 Accept: text/html에 HTML로 응답할 수 있다 → 안전으로 보지 않고 약한 위험 근거로 둔다.
     */
    private static Evidence responseBody(Alert alert, String produces) {
        OutputContext context = OutputSite.contextOf(produces);
        if (context == OutputContext.HTML_BODY) {
            return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG,
                    "HTML 응답(produces=" + produces + ")에 이스케이프 없이 출력", alert.location(), ContextScope.FILE,
                    List.of());
        }
        if (context == OutputContext.NON_HTML) {
            return new Evidence(Axis.OUTPUT_CONTEXT, Effect.LOWERS, Strength.STRONG,
                    "응답이 HTML이 아님(produces=" + produces + ")", alert.location(), ContextScope.FILE, List.of());
        }
        String why = produces == null
                ? "produces가 없어 Content-Type이 요청의 Accept에 따라 정해질 수 있음"
                : "produces(" + produces + ")만으로는 응답이 HTML인지 알 수 없음";
        return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.WEAK, why, alert.location(),
                ContextScope.FILE, List.of());
    }

    private static Evidence evidence(JspIndex.OutputPoint point) {
        Location here = new FileLocation(point.path(), point.line());
        List<TraceStep> trace = point.contextLine() > 0 && point.contextLine() != point.line()
                ? List.of(new TraceStep(new FileLocation(point.path(), point.contextLine()), point.detail()))
                : List.of();
        String label = point.context().label();
        String detail = point.detail().equals(label) ? "" : " (" + point.detail() + ")";
        if (point.dynamicEscape()) {
            return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.WEAK,
                    label + "에 출력 - 이스케이프 여부를 정적으로 알 수 없음" + detail, here, ContextScope.FILE, trace);
        }
        if (point.context() == OutputContext.HTML_COMMENT) {
            return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.WEAK,
                    "HTML 주석 안에 이스케이프 없이 출력 - 값에 -->가 들어가면 주석을 빠져나옴", here,
                    ContextScope.FILE, trace);
        }
        return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG,
                label + "에 이스케이프 없이 출력" + detail, here, ContextScope.FILE, trace);
    }
}
