package io.layerscan.model;

import java.util.List;
import java.util.Objects;

/**
 * 경고 하나에 대한 판단 결과.
 *
 * <p>생성자에서 강제하는 규칙:</p>
 * <ol>
 *   <li>POLICY_EXEMPT는 policyId가 반드시 있어야 한다.</li>
 *   <li>POLICY_EXEMPT가 아닌 처분은 policyId가 없어야 한다.</li>
 *   <li>근거 없는 판단은 없다: 근거가 비어 있으면 NEEDS_REVIEW 또는 POLICY_EXEMPT만 허용한다.
 *       정책 처리는 근거 기반 판단이 아니므로 가짜 근거를 만들어 붙이지 않는다.</li>
 * </ol>
 *
 * @param rationale 소명 문장 초안
 * @param policyId  적용한 조직 정책 ID. POLICY_EXEMPT일 때만 있고, 나머지는 null이다.
 */
public record Judgment(Alert alert, Disposition disposition, Confidence confidence,
                       List<Evidence> evidences, String rationale, String policyId) {

    public Judgment {
        Objects.requireNonNull(alert, "alert");
        Objects.requireNonNull(disposition, "disposition");
        Objects.requireNonNull(confidence, "confidence");
        Objects.requireNonNull(rationale, "rationale");
        evidences = List.copyOf(evidences);

        boolean policy = disposition == Disposition.POLICY_EXEMPT;
        if (policy && (policyId == null || policyId.isBlank())) {
            throw new IllegalArgumentException("POLICY_EXEMPT 처분에는 policyId가 필요하다: " + alert.id());
        }
        if (!policy && policyId != null) {
            throw new IllegalArgumentException(
                    disposition + " 처분에는 policyId를 둘 수 없다 (POLICY_EXEMPT 전용): " + alert.id());
        }
        if (evidences.isEmpty() && !policy && disposition != Disposition.NEEDS_REVIEW) {
            throw new IllegalArgumentException(
                    "근거 없이 " + disposition + " 처분을 낼 수 없다: " + alert.id());
        }
    }
}
