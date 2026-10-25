package io.layerscan.model;

import java.util.List;
import java.util.Objects;

/**
 * 근거 하나. 판단 축 하나에 대해 위험을 올리는지/내리는지와 그 이유를 담는다.
 *
 * @param summary  사람이 읽을 한 줄 설명. 예: "요청 파라미터 keyword가 ${keyword}에 도달"
 * @param location 근거가 관찰된 위치
 * @param scope    이 근거를 얻으려고 본 범위
 * @param trace    근거 경로. 없으면 빈 목록.
 */
public record Evidence(Axis axis, Effect effect, Strength strength,
                       String summary, Location location, ContextScope scope,
                       List<TraceStep> trace) {

    public Evidence {
        Objects.requireNonNull(axis, "axis");
        Objects.requireNonNull(effect, "effect");
        Objects.requireNonNull(strength, "strength");
        Objects.requireNonNull(summary, "summary");
        Objects.requireNonNull(location, "location");
        Objects.requireNonNull(scope, "scope");
        if (summary.isBlank()) {
            throw new IllegalArgumentException("summary가 비어 있다");
        }
        trace = List.copyOf(trace);
    }
}
