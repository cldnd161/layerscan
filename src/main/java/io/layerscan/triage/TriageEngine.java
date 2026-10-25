package io.layerscan.triage;

import io.layerscan.model.Alert;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;
import io.layerscan.model.Judgment;

import java.util.List;

/**
 * 근거를 조합해 처분을 추천한다.
 *
 * <p>P0 단계에는 규칙표가 없다. 근거가 없으면 NEEDS_REVIEW / LOW를 내고,
 * 근거가 있어도 적용할 규칙이 아직 없으므로 같은 처분을 낸다.
 * 규칙표(SQLI·XSS 등)는 P2에서 이 클래스에 붙인다.</p>
 */
public final class TriageEngine {

    static final String NO_EVIDENCE_RATIONALE =
            "판단 근거를 찾지 못했다. 사람이 직접 확인해야 한다.";

    /** 근거 수집 없이 경고만으로 판단한다. */
    public Judgment triage(Alert alert) {
        return triage(alert, List.of());
    }

    public Judgment triage(Alert alert, List<Evidence> evidences) {
        if (evidences.isEmpty()) {
            return new Judgment(alert, Disposition.NEEDS_REVIEW, Confidence.LOW,
                    List.of(), NO_EVIDENCE_RATIONALE, null);
        }
        // 규칙표가 생기기 전까지는 근거가 있어도 추천하지 않는다 (근거 없는 판단 금지 원칙).
        String rationale = "근거 " + evidences.size() + "개가 있으나 "
                + alert.category() + " 유형에 적용할 판단 규칙이 아직 없다. 사람이 직접 확인해야 한다.";
        // 정책 적용(POLICY_EXEMPT)은 P4에서 붙인다. 지금은 policyId가 항상 null이다.
        return new Judgment(alert, Disposition.NEEDS_REVIEW, Confidence.LOW, evidences, rationale, null);
    }
}
