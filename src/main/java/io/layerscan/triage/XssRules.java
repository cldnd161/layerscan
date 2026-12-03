package io.layerscan.triage;

import io.layerscan.model.Axis;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.Strength;
import io.layerscan.triage.RuleTable.Rule;

import java.util.List;

import static io.layerscan.triage.RuleTable.TEST_CODE;

/**
 * XSS 판단 규칙표 (P2-2a 지시서). 위에서부터 처음 맞는 규칙을 쓴다.
 *
 * <p>CONFIRMED에는 ① 입력 출처와 ② 출력 맥락이 모두 위험 올림(강)이어야 한다.
 * 요청 값이 닿아도 출력 맥락 근거가 없으면 5행(사람 확인)이다.
 * 2행(② LOWERS: JSON 응답·textContent 등)은 P2-2b부터 실제로 쓰인다.
 * 2-2행(③ 모듈의 XSS 필터가 범위·맥락에 맞게 등록됨)은 필터 구현을 확인하지 않으므로 MEDIUM이다 (11/30).
 * ③ LOWERS / WEAK(맥락에 맞지 않을 수 있는 방어)는 3행의 "③ LOWERS 없음"에 걸려 5행으로 간다.
 * ③ 중간 방어 수집기가 생기기 전까지 CONFIRMED의 확신도는 MEDIUM이다.</p>
 */
public final class XssRules implements CategoryRules {

    private static final List<Rule> RULES = List.of(
            new Rule("1", "⑤ LOWERS / STRONG",
                    f -> f.has(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG),
                    Disposition.NOT_OWN_CODE, Confidence.HIGH,
                    f -> f.summary(Axis.OWNERSHIP, Effect.LOWERS) + " - 자사 코드가 아니다."),
            new Rule("1-2", "⑤ LOWERS / WEAK (테스트 코드)",
                    f -> f.has(Axis.OWNERSHIP, Effect.LOWERS, Strength.WEAK),
                    Disposition.NEEDS_REVIEW, Confidence.MEDIUM,
                    f -> TEST_CODE + " ① 근거: " + f.firstSummary(Axis.INPUT_SOURCE)),
            new Rule("2", "② LOWERS / STRONG",
                    f -> f.has(Axis.OUTPUT_CONTEXT, Effect.LOWERS, Strength.STRONG),
                    Disposition.LIKELY_FALSE_POSITIVE, Confidence.HIGH,
                    f -> f.summary(Axis.OUTPUT_CONTEXT, Effect.LOWERS) + ". HTML로 해석되지 않는 출력이다."),
            // 공통 XSS 필터는 요청 파라미터를 감싸서 변환한다. 모델 속성(① UNKNOWN, DB 값 등)은 필터를 거치지 않으므로
            // ① RAISES(요청 값)일 때만 쓴다 (11/30 검수 정정). ① UNKNOWN + ③ LOWERS / STRONG은 5행이다.
            new Rule("2-2", "③ LOWERS / STRONG, ① RAISES",
                    f -> f.has(Axis.DEFENSE, Effect.LOWERS, Strength.STRONG)
                            && f.has(Axis.INPUT_SOURCE, Effect.RAISES),
                    Disposition.LIKELY_FALSE_POSITIVE, Confidence.MEDIUM,
                    f -> f.summaryAt(Axis.DEFENSE, Effect.LOWERS) + ". 요청 값이 필터를 거친다. "
                            + "필터 구현 내용은 확인하지 않았다 (① " + f.firstSummary(Axis.INPUT_SOURCE) + ")."),
            new Rule("3","① RAISES / STRONG, ① LOWERS 없음, ② RAISES / STRONG, ③ LOWERS 없음",
                    f -> f.has(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG)
                            && !f.has(Axis.INPUT_SOURCE, Effect.LOWERS)
                            && f.has(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG)
                            && !f.has(Axis.DEFENSE, Effect.LOWERS),
                    Disposition.CONFIRMED, Confidence.MEDIUM,
                    f -> f.summary(Axis.INPUT_SOURCE, Effect.RAISES) + "가 "
                            + f.summary(Axis.OUTPUT_CONTEXT, Effect.RAISES) + ". " + f.defenseNote()),
            new Rule("4", "① LOWERS / STRONG, ① RAISES 없음",
                    f -> f.has(Axis.INPUT_SOURCE, Effect.LOWERS, Strength.STRONG)
                            && !f.has(Axis.INPUT_SOURCE, Effect.RAISES),
                    Disposition.LIKELY_FALSE_POSITIVE, Confidence.HIGH,
                    f -> f.summary(Axis.INPUT_SOURCE, Effect.LOWERS) + "만 출력한다. 외부 입력이 닿지 않는다."),
            new Rule("5", "그 밖 (① 없음·UNKNOWN·엇갈림, ② 없음, ③ LOWERS 있음)",
                    f -> true,
                    Disposition.NEEDS_REVIEW, Confidence.LOW,
                    f -> "입력 출처·출력 맥락을 확정하지 못했다 (" + f.firstSummary(Axis.INPUT_SOURCE)
                            + " / " + f.firstSummary(Axis.OUTPUT_CONTEXT) + "). 사람이 직접 확인해야 한다."));

    @Override
    public Decision decide(List<Evidence> evidences) {
        return RuleTable.decide(RULES, evidences);
    }
}
