package io.layerscan.model;

/** 경고 유형. 판단 규칙표를 고르는 기준이 된다. */
public enum Category {
    SQLI,
    XSS,
    AUTHZ,
    EXPOSURE,
    ARTIFACT,
    /**
     * 자원 해제 누락 등 자원 관리 결함 (CWE-404, CWE-772).
     * 현장에서는 코드 품질로 일괄 처리되기도 하지만 정탐이 섞이는 대표 유형이라 별도로 둔다.
     */
    RESOURCE,
    /**
     * 보안 영향보다 코드 품질 성격의 룰 (예외 처리, private 배열 반환 등).
     * 현장에서는 정책적으로 일괄 처리되는 경우가 많다.
     */
    CODE_QUALITY,
    /** 위 유형으로 매핑되지 않는 경고 (예: SARIF의 알 수 없는 규칙). 규칙표가 없으므로 항상 NEEDS_REVIEW. */
    OTHER
}
