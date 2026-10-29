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

/**
 * SQL 삽입 판단 규칙표 (설계 v2 4장). 위에서부터 처음 맞는 규칙을 쓴다.
 * YAML로 옮기기 전까지(P4) 규칙을 이 표 한 곳에 모아 둔다.
 *
 * <p>테스트 코드(⑤ LOWERS / WEAK)는 ① 위험 올림이어도 CONFIRMED로 내지 않는다 (1-2행, 10/26 검수).
 * ① 입력 출처에 위험 올림과 내림이 함께 있으면 2·3·4행에 맞지 않고 5행(사람 확인)으로 간다.
 * ③ 중간 방어 수집기가 생기기 전까지 CONFIRMED의 확신도는 MEDIUM이다 (10/26 결정).</p>
 */
public final class SqliRules implements CategoryRules {

    private record Rule(String no, String condition, Predicate<Facts> when, Disposition disposition,
                        Confidence confidence, Function<Facts, String> rationale) {
    }

    static final String DEFENSE_NOT_CHECKED = "중간 방어는 아직 확인하지 않았다.";
    static final String TEST_CODE = "테스트 코드에 있는 경고다. 운영에 배포되는지 확인해야 한다.";

    private static final List<Rule> RULES = List.of(
            new Rule("1", "⑤ LOWERS / STRONG",
                    f -> f.has(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG),
                    Disposition.NOT_OWN_CODE, Confidence.HIGH,
                    f -> f.summary(Axis.OWNERSHIP, Effect.LOWERS) + " — 자사 코드가 아니다."),
            new Rule("1-2", "⑤ LOWERS / WEAK (테스트 코드)",
                    f -> f.has(Axis.OWNERSHIP, Effect.LOWERS, Strength.WEAK),
                    Disposition.NEEDS_REVIEW, Confidence.MEDIUM,
                    f -> TEST_CODE + " ① 근거: " + f.firstSummary(Axis.INPUT_SOURCE)),
            new Rule("2","① RAISES / STRONG, ① LOWERS 없음, ③ LOWERS 없음",
                    f -> f.has(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG)
                            && !f.has(Axis.INPUT_SOURCE, Effect.LOWERS) && !f.has(Axis.DEFENSE, Effect.LOWERS),
                    Disposition.CONFIRMED, Confidence.MEDIUM,
                    f -> f.summary(Axis.INPUT_SOURCE, Effect.RAISES) + ". " + DEFENSE_NOT_CHECKED),
            new Rule("3", "① RAISES / STRONG, ① LOWERS 없음, ③ LOWERS 있음",
                    f -> f.has(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG)
                            && !f.has(Axis.INPUT_SOURCE, Effect.LOWERS) && f.has(Axis.DEFENSE, Effect.LOWERS),
                    Disposition.NEEDS_REVIEW, Confidence.MEDIUM,
                    f -> f.summary(Axis.INPUT_SOURCE, Effect.RAISES) + ". 중간 방어 근거("
                            + f.summary(Axis.DEFENSE, Effect.LOWERS) + ")가 있어 사람이 확인해야 한다."),
            new Rule("4", "① LOWERS / STRONG, ① RAISES 없음",
                    f -> f.has(Axis.INPUT_SOURCE, Effect.LOWERS, Strength.STRONG)
                            && !f.has(Axis.INPUT_SOURCE, Effect.RAISES),
                    Disposition.LIKELY_FALSE_POSITIVE, Confidence.HIGH,
                    f -> f.summary(Axis.INPUT_SOURCE, Effect.LOWERS) + ". 외부 입력이 닿지 않는다."),
            new Rule("5", "그 밖 (① 없음·UNKNOWN·WEAK·엇갈림)",
                    f -> true,
                    Disposition.NEEDS_REVIEW, Confidence.LOW,
                    f -> "입력 출처를 확정하지 못했다 (" + f.firstSummary(Axis.INPUT_SOURCE)
                            + "). 사람이 직접 확인해야 한다."));

    @Override
    public Decision decide(List<Evidence> evidences) {
        Facts facts = new Facts(evidences);
        for (Rule rule : RULES) {
            if (rule.when().test(facts)) {
                return new Decision(rule.no(), rule.disposition(), rule.confidence(), rule.rationale().apply(facts));
            }
        }
        throw new IllegalStateException("마지막 규칙은 항상 맞아야 한다");
    }

    /** 규칙 조건을 표처럼 읽히게 하는 도우미. */
    private record Facts(List<Evidence> evidences) {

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

        String firstSummary(Axis axis) {
            return evidences.stream().filter(e -> e.axis() == axis)
                    .map(Evidence::summary).findFirst().orElse(axis.label() + " 근거 없음");
        }
    }
}
