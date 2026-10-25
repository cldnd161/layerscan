package io.layerscan.model;

/** 6가지 판단 축. 근거(Evidence)는 반드시 이 중 하나에 속한다. */
public enum Axis {
    INPUT_SOURCE("① 입력 출처"),
    OUTPUT_CONTEXT("② 출력 맥락"),
    DEFENSE("③ 중간 방어"),
    SECURITY_USE("④ 보안 용도"),
    OWNERSHIP("⑤ 코드 소유"),
    CONTROL("⑥ 통제 위치");

    private final String label;

    Axis(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
