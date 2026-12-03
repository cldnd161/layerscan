package io.layerscan.triage;

import io.layerscan.model.Axis;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.Strength;

import java.util.List;
import java.util.function.Function;
import java.util.function.Predicate;

/** 규칙표 공통 부품: 행(Rule), 근거 조회(Facts), 위에서부터 처음 맞는 행 고르기. */
final class RuleTable {

    static final String DEFENSE_NOT_CHECKED = "중간 방어는 아직 확인하지 않았다.";
    /** ③ 근거가 있을 때. ③ 결과별 문장은 P4 소명 초안에서 쓴다 (11/30 검수 제안 1, 최소 수정). */
    static final String DEFENSE_SEE_EVIDENCE = "중간 방어: ③ 근거 참고.";
    static final String TEST_CODE = "테스트 코드에 있는 경고다. 운영에 배포되는지 확인해야 한다.";

    private RuleTable() {
    }

    /** 규칙표의 한 행. condition은 사람이 읽을 조건 설명이다. */
    record Rule(String no, String condition, Predicate<Facts> when, Disposition disposition,
                Confidence confidence, Function<Facts, String> rationale) {
    }

    static CategoryRules.Decision decide(List<Rule> rules, List<Evidence> evidences) {
        Facts facts = new Facts(evidences);
        for (Rule rule : rules) {
            if (rule.when().test(facts)) {
                return new CategoryRules.Decision(rule.no(), rule.disposition(), rule.confidence(),
                        rule.rationale().apply(facts));
            }
        }
        throw new IllegalStateException("마지막 규칙은 항상 맞아야 한다");
    }

    /** 규칙 조건을 표처럼 읽히게 하는 도우미. */
    record Facts(List<Evidence> evidences) {

        boolean has(Axis axis) {
            return evidences.stream().anyMatch(e -> e.axis() == axis);
        }

        /** ③ 근거가 있으면 "③ 근거 참고", 없으면 "아직 확인하지 않았다". */
        String defenseNote() {
            return has(Axis.DEFENSE) ? DEFENSE_SEE_EVIDENCE : DEFENSE_NOT_CHECKED;
        }

        boolean has(Axis axis, Effect effect) {
            return evidences.stream().anyMatch(e -> e.axis() == axis && e.effect() == effect);
        }

        boolean has(Axis axis, Effect effect, Strength strength) {
            return evidences.stream()
                    .anyMatch(e -> e.axis() == axis && e.effect() == effect && e.strength() == strength);
        }

        String summary(Axis axis, Effect effect) {
            return evidences.stream().filter(e -> e.axis() == axis && e.effect() == effect)
                    .map(Evidence::summary).findFirst().orElse("");
        }

        /**
         * 요약 + 근거 위치. 예: "nginx가 접근 차단 (…) (deploy/hardened/nginx.conf:17)".
         * 근거 요약에는 위치를 넣지 않으므로(콘솔은 근거 뒤에 위치를 따로 붙임) 소명 초안에서 위치를 붙일 때 쓴다 (12/3).
         */
        String summaryAt(Axis axis, Effect effect) {
            return evidences.stream().filter(e -> e.axis() == axis && e.effect() == effect)
                    .map(e -> e.summary() + " (" + e.location().display() + ")").findFirst().orElse("");
        }

        /**
         * 요약 + trace 위치들. 근거 위치가 경고 파일 자체이고 다른 곳(예: nginx gzip_static 줄)을 trace에 둔 근거용.
         * trace가 없으면 요약만.
         */
        String summaryWithTrace(Axis axis, Effect effect) {
            return evidences.stream().filter(e -> e.axis() == axis && e.effect() == effect)
                    .map(e -> e.trace().isEmpty() ? e.summary() : e.summary() + " ("
                            + e.trace().stream().map(t -> t.location().display())
                            .collect(java.util.stream.Collectors.joining(", ")) + ")")
                    .findFirst().orElse("");
        }

        String firstSummary(Axis axis) {
            return evidences.stream().filter(e -> e.axis() == axis)
                    .map(Evidence::summary).findFirst().orElse(axis.label() + " 근거 없음");
        }
    }
}
