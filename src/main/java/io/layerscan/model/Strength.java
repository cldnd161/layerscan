package io.layerscan.model;

/** 근거의 강도. */
public enum Strength {
    STRONG("강"),
    WEAK("약");

    private final String label;

    Strength(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
