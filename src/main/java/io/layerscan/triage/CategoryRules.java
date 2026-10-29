package io.layerscan.triage;

import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;

import java.util.List;

/** 경고 유형 하나의 판단 규칙표. 근거가 1개 이상일 때만 불린다. */
public interface CategoryRules {

    /**
     * @param rule 맞은 규칙 번호 (표의 행 번호, 예: "2", "1-2")
     */
    record Decision(String rule, Disposition disposition, Confidence confidence, String rationale) {
    }

    Decision decide(List<Evidence> evidences);
}
