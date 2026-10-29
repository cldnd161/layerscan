package io.layerscan.triage;

import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Location;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class TriageEngineTest {

    private static final Location MAPPER = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);
    private static final Location UTIL = new FileLocation("samples/vuln-groupware/Util.java", 7);
    private static final Alert ALERT = new Alert("CODE-001-1", "builtin:CODE-001", Category.SQLI, "CWE-89",
            MAPPER, "MyBatis ${} 사용", null);
    /** 규칙표가 없는 유형. P2-1부터 SQLI에는 규칙표가 있어 "규칙 없음" 확인은 이 경고로 한다. */
    private static final Alert NO_RULE_ALERT = new Alert("ext-0", "sarif:semgrep", Category.OTHER, null,
            MAPPER, "알 수 없는 규칙", null);

    private final TriageEngine engine = new TriageEngine();

    @Test
    void 근거가_없으면_NEEDS_REVIEW_LOW() {
        Judgment judgment = engine.triage(ALERT);

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.LOW);
        assertThat(judgment.evidences()).isEmpty();
        assertThat(judgment.rationale()).isEqualTo(TriageEngine.NO_EVIDENCE_RATIONALE);
        assertThat(judgment.alert()).isSameAs(ALERT);
    }

    @Test
    void 오탐_근거가_강해도_규칙이_없으면_오탐으로_판정하지_않는다() {
        Evidence whitelist = new Evidence(Axis.INPUT_SOURCE, Effect.LOWERS, Strength.STRONG,
                "${sortColumn} 값이 enum 화이트리스트로만 매핑됨", MAPPER, ContextScope.FILE, List.of());

        Judgment judgment = engine.triage(NO_RULE_ALERT, List.of(whitelist));

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.LOW);
        assertThat(judgment.evidences()).containsExactly(whitelist);
    }

    @Test
    void 위험_근거가_강해도_규칙이_없으면_정탐으로_판정하지_않는다() {
        Evidence reached = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 ${keyword}에 도달", MAPPER, ContextScope.LINE, List.of());

        Judgment judgment = engine.triage(NO_RULE_ALERT, List.of(reached));

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.rationale()).contains("OTHER").contains("규칙");
    }

    @Test
    void SQLI_경고는_SQLI_규칙표로_판정한다() {
        Evidence reached = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 가공 없이 ${keyword}에 도달", MAPPER, ContextScope.CALLERS, List.of());

        Judgment judgment = engine.triage(ALERT, List.of(reached));

        assertThat(judgment.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(judgment.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(judgment.policyId()).isNull();
    }

    @Test
    void 매핑되지_않은_OTHER_경고는_NEEDS_REVIEW() {
        Alert other = new Alert("ext-1", "sarif:semgrep", Category.OTHER, null, UTIL, "알 수 없는 규칙", null);

        Judgment judgment = engine.triage(other);

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.LOW);
    }

    @Test
    void OTHER_경고는_강한_위험_근거가_있어도_CONFIRMED가_되지_않는다() {
        Alert other = new Alert("ext-1", "sarif:semgrep", Category.OTHER, null, UTIL, "알 수 없는 규칙", null);
        Evidence reached = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터가 그대로 도달", UTIL, ContextScope.LINE, List.of());

        Judgment judgment = engine.triage(other, List.of(reached));

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.evidences()).containsExactly(reached);
    }

    @Test
    void 코드_품질_경고는_근거가_없으면_NEEDS_REVIEW() {
        Alert quality = new Alert("ext-2", "sarif:semgrep", Category.CODE_QUALITY, "CWE-495", UTIL,
                "private 배열을 그대로 반환", null);

        Judgment judgment = engine.triage(quality);

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.LOW);
        assertThat(judgment.policyId()).isNull();
    }

    @Test
    void 코드_품질_경고는_강한_근거가_있어도_판정하지_않는다() {
        Alert quality = new Alert("ext-2", "sarif:semgrep", Category.CODE_QUALITY, "CWE-495", UTIL,
                "private 배열을 그대로 반환", null);
        Evidence lowers = new Evidence(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG,
                "호출부가 없는 미사용 코드", UTIL, ContextScope.CALLERS, List.of());

        Judgment judgment = engine.triage(quality, List.of(lowers));

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.evidences()).containsExactly(lowers);
        assertThat(judgment.policyId()).isNull();
    }

    @Test
    void 자원_해제_경고는_근거가_없으면_NEEDS_REVIEW() {
        Alert resource = new Alert("ext-3", "sarif:semgrep", Category.RESOURCE, "CWE-772", UTIL,
                "스트림을 닫지 않음", null);

        Judgment judgment = engine.triage(resource);

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.LOW);
        assertThat(judgment.policyId()).isNull();
    }

    @Test
    void 자원_해제_경고는_강한_근거가_있어도_판정하지_않는다() {
        Alert resource = new Alert("ext-3", "sarif:semgrep", Category.RESOURCE, "CWE-772", UTIL,
                "스트림을 닫지 않음", null);
        Evidence closed = new Evidence(Axis.DEFENSE, Effect.LOWERS, Strength.STRONG,
                "try-with-resources로 열어 자동으로 닫힘", UTIL, ContextScope.FILE, List.of());

        Judgment judgment = engine.triage(resource, List.of(closed));

        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.evidences()).containsExactly(closed);
        assertThat(judgment.policyId()).isNull();
    }
}
