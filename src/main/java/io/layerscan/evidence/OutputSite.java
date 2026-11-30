package io.layerscan.evidence;

import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.index.JspContext;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;

import java.util.Optional;

/**
 * 출력 경고 하나의 "요청 경로와 출력 맥락". 축 ③ 수집기가 필터 범위와 방어가 맞는 맥락인지 판단할 때 쓴다.
 *
 * @param requestPath 컨텍스트 경로를 뺀 요청 경로 (예: "/board/preview"). 모르면 null.
 * @param context     출력 맥락. 모르면 null.
 */
public record OutputSite(String requestPath, JspContext context) {

    /** 경고에서 출력 지점 정보를 찾는다. 모르면 빈 값. */
    @FunctionalInterface
    public interface Resolver {
        Optional<OutputSite> resolve(Alert alert, ProjectIndex index);
    }

    /**
     * CODE-002(JSP) 경고: 맥락은 알지만 요청 경로는 모른다 (컨트롤러가 뷰 이름으로 JSP를 고른다).
     * Java 출력 경고(@ResponseBody)의 요청 경로는 P2-2b-B에서 핸들러 매핑으로 채운다.
     */
    public static Resolver jsp() {
        return (alert, index) -> JspOutputDetector.refOf(alert, index.jsps())
                .map(point -> new OutputSite(null, point.context()));
    }
}
