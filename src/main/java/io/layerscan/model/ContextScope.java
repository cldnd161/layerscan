package io.layerscan.model;

/**
 * 근거를 얻으려고 본 범위.
 * 도구가 보여주는 범위와 사람이 필요로 하는 범위의 차이를 기록하기 위한 연구 지표.
 */
public enum ContextScope {
    LINE("해당 줄"),
    FILE("파일 전체"),
    CALLERS("호출부"),
    PROJECT_CONFIG("프로젝트 설정"),
    DEPLOY("배포 환경"),
    RUNTIME("실제 응답");

    private final String label;

    ContextScope(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
