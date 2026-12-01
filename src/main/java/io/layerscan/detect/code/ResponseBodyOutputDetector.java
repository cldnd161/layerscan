package io.layerscan.detect.code;

import io.layerscan.detect.Detector;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.HandlerInfo;
import io.layerscan.index.SourceIndex.ReturnPoint;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * CODE-002 (Java): 응답 본문 핸들러(@ResponseBody·@RestController)가 메서드 파라미터를 넣은 문자열을 반환하는 return 문.
 *
 * <p>경고를 만들지 않는 것: 객체·DTO·VO 반환(메시지 변환기가 JSON 등으로 바꿈), 파라미터가 return 식에 없는 문자열,
 * 응답 본문이 아닌 핸들러의 문자열(뷰 이름).</p>
 *
 * <p>경고 id는 {@code CODE-002:<경로>:<줄>:return} 형식이다 (JSP 출력의 {@code :<열>}과 겹치지 않음).
 * 수집기는 {@link #refOf}로 핸들러와 return 문을 되찾는다.</p>
 */
public final class ResponseBodyOutputDetector implements Detector {

    public static final String SOURCE = JspOutputDetector.SOURCE;
    private static final Set<String> STRING_TYPES = Set.of(
            "String", "java.lang.String", "CharSequence", "java.lang.CharSequence");

    /** 경고 하나가 가리키는 핸들러와 return 문. */
    public record Ref(HandlerInfo handler, ReturnPoint point) {
    }

    @Override
    public List<Alert> detect(ProjectIndex index) {
        List<Alert> alerts = new ArrayList<>();
        for (Ref ref : refs(index.sources())) {
            HandlerInfo handler = ref.handler();
            String path = handler.method().path();
            alerts.add(new Alert(alertId(path, ref.point().line()), SOURCE, Category.XSS, "CWE-79",
                    new FileLocation(path, ref.point().line()),
                    "@ResponseBody 메서드 " + handler.method().displayName() + "가 파라미터("
                            + String.join(", ", ref.point().params()) + ")를 넣은 문자열을 반환한다 ("
                            + (handler.produces() == null ? "produces 없음" : "produces=" + handler.produces()) + ")",
                    index.modules().moduleOf(path)));
        }
        alerts.sort(Comparator.comparing((Alert a) -> ((FileLocation) a.location()).path())
                .thenComparingInt(a -> ((FileLocation) a.location()).line()));
        return alerts;
    }

    private static List<Ref> refs(SourceIndex sources) {
        List<Ref> refs = new ArrayList<>();
        for (HandlerInfo handler : sources.handlers()) {
            if (!handler.responseBody() || !STRING_TYPES.contains(handler.returnType())) {
                continue;
            }
            for (ReturnPoint point : handler.returns()) {
                if (!point.params().isEmpty()) {
                    refs.add(new Ref(handler, point));
                }
            }
        }
        return refs;
    }

    static String alertId(String path, int line) {
        return JspOutputDetector.RULE_ID + ":" + path + ":" + line + ":return";
    }

    /** 이 탐지기가 낸 경고라면, 그 경고의 핸들러와 return 문을 되찾는다. */
    public static Optional<Ref> refOf(Alert alert, SourceIndex sources) {
        if (!SOURCE.equals(alert.source()) || !(alert.location() instanceof FileLocation location)
                || !alert.id().equals(alertId(location.path(), location.line()))) {
            return Optional.empty();
        }
        return refs(sources).stream()
                .filter(ref -> ref.handler().method().path().equals(location.path())
                        && ref.point().line() == location.line())
                .findFirst();
    }
}
