package io.layerscan.model;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JudgmentTest {

    private static final Location LOCATION = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);
    private static final Alert ALERT = new Alert("CODE-001-1", "builtin:CODE-001", Category.SQLI, "CWE-89",
            LOCATION, "MyBatis ${} 사용", null);
    private static final Evidence REACHED = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
            "요청 파라미터 keyword가 ${keyword}에 도달", LOCATION, ContextScope.LINE, List.of());

    @Test
    void 근거_없이_NEEDS_REVIEW는_만들_수_있다() {
        Judgment judgment = new Judgment(ALERT, Disposition.NEEDS_REVIEW, Confidence.LOW, List.of(), "근거 없음", null);

        assertThat(judgment.evidences()).isEmpty();
    }

    @Test
    void 근거_없이_다른_처분은_만들_수_없다() {
        for (Disposition disposition : Disposition.values()) {
            // POLICY_EXEMPT는 근거 없이 허용된다 (아래 정책 테스트에서 따로 확인)
            if (disposition == Disposition.NEEDS_REVIEW || disposition == Disposition.POLICY_EXEMPT) {
                continue;
            }
            assertThatThrownBy(() -> new Judgment(ALERT, disposition, Confidence.HIGH, List.of(), "근거 없음", null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining(disposition.name());
        }
    }

    @Test
    void 근거_목록은_밖에서_바꿔도_영향받지_않는다() {
        List<Evidence> evidences = new ArrayList<>();
        evidences.add(REACHED);
        Judgment judgment = new Judgment(ALERT, Disposition.CONFIRMED, Confidence.HIGH, evidences, "입증됨", null);

        evidences.clear();

        assertThat(judgment.evidences()).hasSize(1);
    }

    @Test
    void 정책_처분은_정책_ID가_있으면_근거_없이_만들_수_있다() {
        Judgment judgment = new Judgment(ALERT, Disposition.POLICY_EXEMPT, Confidence.HIGH, List.of(),
                "코드 품질 룰 일괄 처리", "POL-001");

        assertThat(judgment.policyId()).isEqualTo("POL-001");
        assertThat(judgment.evidences()).isEmpty();
    }

    @Test
    void 정책_처분에_정책_ID가_없으면_거부한다() {
        assertThatThrownBy(() -> new Judgment(ALERT, Disposition.POLICY_EXEMPT, Confidence.HIGH, List.of(),
                "코드 품질 룰 일괄 처리", null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("policyId");
        assertThatThrownBy(() -> new Judgment(ALERT, Disposition.POLICY_EXEMPT, Confidence.HIGH, List.of(),
                "코드 품질 룰 일괄 처리", "  "))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("policyId");
    }

    @Test
    void 정책이_아닌_처분에_정책_ID가_있으면_거부한다() {
        for (Disposition disposition : Disposition.values()) {
            if (disposition == Disposition.POLICY_EXEMPT) {
                continue;
            }
            // 근거를 붙여서 "근거 없음" 규칙이 아니라 정책 ID 규칙으로 거부되는지 확인한다
            assertThatThrownBy(() -> new Judgment(ALERT, disposition, Confidence.HIGH, List.of(REACHED),
                    "입증됨", "POL-001"))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("policyId")
                    .hasMessageContaining(disposition.name());
        }
    }
}
