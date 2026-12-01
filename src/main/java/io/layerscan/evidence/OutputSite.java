package io.layerscan.evidence;

import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.index.OutputContext;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * 출력 경고 하나의 "요청 경로와 출력 맥락". 축 ③ 수집기가 필터 범위와 방어가 맞는 맥락인지 판단할 때 쓴다.
 *
 * @param requestPath 컨텍스트 경로를 뺀 요청 경로 (예: "/board/preview"). 모르면 null.
 * @param context     출력 맥락. 모르면 null.
 */
public record OutputSite(String requestPath, OutputContext context) {

    /** 경고에서 출력 지점 정보를 찾는다. 모르면 빈 값. */
    @FunctionalInterface
    public interface Resolver {
        Optional<OutputSite> resolve(Alert alert, ProjectIndex index);
    }

    /**
     * CODE-002(JSP) 경고: 맥락은 알지만 요청 경로는 모른다 (컨트롤러가 뷰 이름으로 JSP를 고른다).
     */
    public static Resolver jsp() {
        return (alert, index) -> JspOutputDetector.refOf(alert, index.jsps())
                .map(point -> new OutputSite(null, point.context()));
    }

    /**
     * CODE-002(Java @ResponseBody) 경고: 요청 경로는 핸들러 매핑 리터럴에서, 맥락은 produces에서 정한다.
     * 경로가 리터럴이 아니면 requestPath는 null이다.
     */
    public static Resolver java() {
        return (alert, index) -> ResponseBodyOutputDetector.refOf(alert, index.sources())
                .map(ref -> new OutputSite(ref.handler().requestPath(), contextOf(ref.handler().produces())));
    }

    /** 기본 Resolver 목록: JSP, Java. */
    public static List<Resolver> standard() {
        return List.of(jsp(), java());
    }

    private static final Set<String> NON_HTML_TYPES = Set.of("application/json", "text/plain", "application/xml");

    /**
     * produces → 출력 맥락.
     * text/html이 있으면 HTML 본문, application/json·text/plain·application/xml만이면 HTML 아님, 그 밖(없음 포함)은 모름.
     */
    public static OutputContext contextOf(String produces) {
        if (produces == null) {
            return OutputContext.UNKNOWN;
        }
        List<String> types = Arrays.stream(produces.split(","))
                .map(t -> t.split(";")[0].trim().toLowerCase(Locale.ROOT))
                .filter(t -> !t.isEmpty())
                .toList();
        if (types.contains("text/html")) {
            return OutputContext.HTML_BODY;
        }
        if (!types.isEmpty() && NON_HTML_TYPES.containsAll(types)) {
            return OutputContext.NON_HTML;
        }
        return OutputContext.UNKNOWN;
    }
}
