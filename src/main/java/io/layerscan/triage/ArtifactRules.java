package io.layerscan.triage;

import io.layerscan.model.Axis;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.Strength;
import io.layerscan.triage.RuleTable.Rule;

import java.util.List;

/**
 * 배포 위험 파일(ARTIFACT, DEP-001) 판단 규칙표 (12/2 P3 지시서). 위에서부터 처음 맞는 규칙을 쓴다.
 *
 * <p>2·3행은 nginx 설정만 보고 정한다. 실제 응답(RUN 계층)은 확인하지 않으므로 확신도는 MEDIUM이다.
 * 2행 소명의 "파일은 남아 있으나"는 현장 처분("원칙상 삭제 대상이나 통제됨")을 반영한 문장이다.
 * 삭제 권고 문구는 넣지 않는다 (처분은 사람이 정한다).</p>
 */
public final class ArtifactRules implements CategoryRules {

    private static final List<Rule> RULES = List.of(
            new Rule("1", "⑤ LOWERS / STRONG",
                    f -> f.has(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG),
                    Disposition.LIKELY_FALSE_POSITIVE, Confidence.HIGH,
                    f -> f.summaryWithTrace(Axis.OWNERSHIP, Effect.LOWERS) + ". 빌드 산출물로 보인다."),
            new Rule("2", "⑥ LOWERS / STRONG",
                    f -> f.has(Axis.CONTROL, Effect.LOWERS, Strength.STRONG),
                    Disposition.CONTROLLED_ELSEWHERE, Confidence.MEDIUM,
                    f -> f.summaryAt(Axis.CONTROL, Effect.LOWERS)
                            + ". 파일은 남아 있으나 외부에서 내려받을 수 없다. 실제 응답은 확인하지 않았다."),
            new Rule("3", "⑤ RAISES / STRONG, ⑥ RAISES / STRONG",
                    f -> f.has(Axis.OWNERSHIP, Effect.RAISES, Strength.STRONG)
                            && f.has(Axis.CONTROL, Effect.RAISES, Strength.STRONG),
                    Disposition.CONFIRMED, Confidence.MEDIUM,
                    f -> f.summary(Axis.OWNERSHIP, Effect.RAISES) + "이고 "
                            + f.summaryAt(Axis.CONTROL, Effect.RAISES) + ". 외부에서 내려받을 수 있다."),
            new Rule("4", "그 밖 (⑤ RAISES / WEAK, ⑥ UNKNOWN·WEAK 등)",
                    f -> true,
                    Disposition.NEEDS_REVIEW, Confidence.LOW,
                    f -> "파일 성격·서빙 여부를 확정하지 못했다 (" + f.firstSummary(Axis.OWNERSHIP)
                            + " / " + f.firstSummary(Axis.CONTROL) + "). 사람이 직접 확인해야 한다."));

    @Override
    public Decision decide(List<Evidence> evidences) {
        return RuleTable.decide(RULES, evidences);
    }
}
