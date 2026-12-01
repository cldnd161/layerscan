package io.layerscan.index;

/** JSP 출력 지점의 출력 맥락. 위치(템플릿 텍스트·HTML 속성·script 블록)로 정한다. */
public enum OutputContext {
    SCRIPT_STRING("script 안 JS 문자열"),
    SCRIPT_CODE("script 안 JS 코드"),
    HTML_ATTR("HTML 속성값"),
    URL_OR_EVENT_ATTR("URL·이벤트 속성값"),
    HTML_BODY("HTML 본문"),
    /** HTML 주석 {@code <!-- -->} 안. JSP 주석과 달리 서버가 그대로 출력하므로, 값에 {@code -->}가 들어가면 빠져나온다. */
    HTML_COMMENT("HTML 주석"),
    /** 응답이 HTML이 아님 (@ResponseBody의 produces가 application/json·text/plain·application/xml만). */
    NON_HTML("HTML이 아닌 응답"),
    /** 응답의 Content-Type을 정적으로 알 수 없음 (@ResponseBody에 produces가 없거나 리터럴이 아님). */
    UNKNOWN("출력 맥락 모름");

    private final String label;

    OutputContext(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
