package io.layerscan.detect.code;

import io.layerscan.detect.Detector;
import io.layerscan.index.JspIndex;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * CODE-002: JSP 템플릿에서 이스케이프 없이 출력하는 지점 하나마다 경고를 낸다.
 *
 * <p>경고 id는 {@code CODE-002:<경로>:<줄>:<열>} 형식이다. 한 줄에 출력이 여럿이어도 구분되도록 열을 넣는다.
 * 수집기는 {@link #refOf}로 출력 지점을 되찾는다. 이 형식은 이 클래스 안에서만 다룬다.</p>
 */
public final class JspOutputDetector implements Detector {

    public static final String RULE_ID = "CODE-002";
    public static final String SOURCE = "builtin:" + RULE_ID;

    @Override
    public List<Alert> detect(ProjectIndex index) {
        return index.jsps().points().stream()
                .sorted(Comparator.comparing(JspIndex.OutputPoint::path)
                        .thenComparingInt(JspIndex.OutputPoint::line)
                        .thenComparingInt(JspIndex.OutputPoint::column))
                .map(point -> new Alert(alertId(point), SOURCE, Category.XSS, "CWE-79",
                        new FileLocation(point.path(), point.line()),
                        "JSP가 " + point.raw() + "를 이스케이프 없이 출력한다 (" + point.context().label() + ")",
                        index.modules().moduleOf(point.path())))
                .toList();
    }

    static String alertId(JspIndex.OutputPoint point) {
        return RULE_ID + ":" + point.path() + ":" + point.line() + ":" + point.column();
    }

    /** 이 탐지기가 낸 경고라면, 그 경고의 출력 지점을 색인에서 되찾는다. */
    public static Optional<JspIndex.OutputPoint> refOf(Alert alert, JspIndex jsps) {
        if (!SOURCE.equals(alert.source()) || !(alert.location() instanceof FileLocation location)) {
            return Optional.empty();
        }
        return jsps.pointsAt(location.path(), location.line()).stream()
                .filter(point -> alertId(point).equals(alert.id()))
                .findFirst();
    }
}
