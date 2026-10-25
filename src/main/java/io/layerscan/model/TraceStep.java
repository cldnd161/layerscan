package io.layerscan.model;

import java.util.Objects;

/** 근거 경로의 한 단계. 예: Controller의 요청 파라미터 → Mapper XML의 ${}. */
public record TraceStep(Location location, String note) {

    public TraceStep {
        Objects.requireNonNull(location, "location");
        Objects.requireNonNull(note, "note");
    }
}
