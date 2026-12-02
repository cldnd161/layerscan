package io.layerscan.triage;

import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;
import io.layerscan.model.Judgment;

import java.util.List;
import java.util.Map;

/**
 * 근거를 조합해 처분을 추천한다. 경고 유형(category)으로 규칙표를 고른다.
 *
 * <p>근거가 없으면 유형과 관계없이 NEEDS_REVIEW / LOW다.
 * 규칙표가 없는 유형은 근거가 있어도 추천하지 않고 NEEDS_REVIEW / LOW를 낸다 (근거 없는 판단 금지 원칙).</p>
 */
public final class TriageEngine {

    static final String NO_EVIDENCE_RATIONALE =
            "판단 근거를 찾지 못했다. 사람이 직접 확인해야 한다.";

    private final Map<Category, CategoryRules> rules;

    /** 기본 규칙표: SQLI, XSS, ARTIFACT. */
    public TriageEngine() {
        this(Map.of(Category.SQLI, new SqliRules(), Category.XSS, new XssRules(),
                Category.ARTIFACT, new ArtifactRules()));
    }

    public TriageEngine(Map<Category, CategoryRules> rules) {
        this.rules = Map.copyOf(rules);
    }

    /** 근거 수집 없이 경고만으로 판단한다. */
    public Judgment triage(Alert alert) {
        return triage(alert, List.of());
    }

    public Judgment triage(Alert alert, List<Evidence> evidences) {
        if (evidences.isEmpty()) {
            return new Judgment(alert, Disposition.NEEDS_REVIEW, Confidence.LOW,
                    List.of(), NO_EVIDENCE_RATIONALE, null);
        }
        CategoryRules categoryRules = rules.get(alert.category());
        if (categoryRules == null) {
            String rationale = "근거 " + evidences.size() + "개가 있으나 "
                    + alert.category() + " 유형에 적용할 판단 규칙이 아직 없다. 사람이 직접 확인해야 한다.";
            return new Judgment(alert, Disposition.NEEDS_REVIEW, Confidence.LOW, evidences, rationale, null);
        }
        CategoryRules.Decision decision = categoryRules.decide(evidences);
        // 정책 적용(POLICY_EXEMPT)은 P4에서 붙인다. 지금은 policyId가 항상 null이다.
        return new Judgment(alert, decision.disposition(), decision.confidence(), evidences,
                decision.rationale(), null);
    }
}
