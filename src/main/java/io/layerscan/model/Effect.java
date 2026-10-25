package io.layerscan.model;

/** 근거가 위험 판단에 주는 방향. */
public enum Effect {
    RAISES("위험 올림"),
    LOWERS("위험 내림"),
    UNKNOWN("판단 불가");

    private final String label;

    Effect(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
