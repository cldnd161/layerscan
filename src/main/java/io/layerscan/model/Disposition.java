package io.layerscan.model;

/** 처분 추천. 정탐/오탐 이분법 대신 현장 판단 범주를 그대로 쓴다. */
public enum Disposition {
    CONFIRMED("위험이 근거로 입증됨"),
    NEEDS_REVIEW("근거가 부족하거나 엇갈림"),
    LIKELY_FALSE_POSITIVE("오탐 근거가 강함"),
    CONTROLLED_ELSEWHERE("코드 밖에서 통제됨"),
    NOT_OWN_CODE("자사 코드가 아님"),
    POLICY_EXEMPT("조직 정책으로 일괄 처리 (근거 기반 아님)");

    private final String label;

    Disposition(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
