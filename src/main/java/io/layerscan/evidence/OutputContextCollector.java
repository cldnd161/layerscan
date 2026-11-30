package io.layerscan.evidence;

import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.index.JspContext;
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

/**
 * 축 ② 출력 맥락 (XSS만). JSP 출력 지점의 맥락(HTML 본문·속성·script)을 근거로 낸다.
 *
 * <p>JSP 템플릿의 출력 지점은 모두 HTML로 해석되는 위치라서 지금은 RAISES뿐이다.
 * 대부분 STRONG이고, 아래 두 경우만 WEAK다 (→ XSS 규칙 5, 사람 확인).</p>
 * <ul>
 *   <li>HTML 주석 안: 값에 {@code -->}가 들어가야 빠져나온다</li>
 *   <li>c:out의 escapeXml 값이 EL: 이스케이프 여부를 정적으로 알 수 없다</li>
 * </ul>
 * <p>
 * JSON 응답·textContent 같은 LOWERS 근거는 P2-2b에서 생긴다.
 * scope는 FILE이다 (script 블록 안인지 판단하려고 파일 앞부분을 본다).</p>
 */
public final class OutputContextCollector implements EvidenceCollector {

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        if (alert.category() != Category.XSS) {
            return List.of();
        }
        return JspOutputDetector.refOf(alert, index.jsps())
                .map(point -> List.of(evidence(point)))
                .orElse(List.of());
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
        if (point.context() == JspContext.HTML_COMMENT) {
            return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.WEAK,
                    "HTML 주석 안에 이스케이프 없이 출력 - 값에 -->가 들어가면 주석을 빠져나옴", here,
                    ContextScope.FILE, trace);
        }
        return new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG,
                label + "에 이스케이프 없이 출력" + detail, here, ContextScope.FILE, trace);
    }
}
