package io.layerscan.triage;

import io.layerscan.model.Axis;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SqliRulesTest {

    private final SqliRules rules = new SqliRules();

    private static Evidence ev(Axis axis, Effect effect, Strength strength, String summary) {
        return new Evidence(axis, effect, strength, summary, new FileLocation("a/B.java", 1), ContextScope.FILE,
                List.of());
    }

    private static final Evidence OWN = ev(Axis.OWNERSHIP, Effect.RAISES, Strength.WEAK, "판단 대상인 자사 소스");
    private static final Evidence NOT_OWN = ev(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG, "빌드 산출물·외부 코드 경로 (build/)");
    private static final Evidence TEST_CODE = ev(Axis.OWNERSHIP, Effect.LOWERS, Strength.WEAK, "테스트 코드 (운영 배포 대상 아님)");
    private static final Evidence REQUEST = ev(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
            "요청 파라미터 days가 가공 없이 ${days}에 도달 (BoardController.search, 호출부 2단계)");
    private static final Evidence ENUM = ev(Axis.INPUT_SOURCE, Effect.LOWERS, Strength.STRONG,
            "${sortColumn}에는 enum 화이트리스트에서 나온 값만 들어감");
    private static final Evidence UNKNOWN = ev(Axis.INPUT_SOURCE, Effect.UNKNOWN, Strength.WEAK,
            "${days}: 값이 가공되어 추적을 멈춤");
    private static final Evidence DEFENSE = ev(Axis.DEFENSE, Effect.LOWERS, Strength.STRONG, "숫자만 허용하는 검증");

    @Test
    void 규칙1_코드_소유_LOWERS_STRONG이면_NOT_OWN_CODE_HIGH_입력_출처보다_먼저() {
        CategoryRules.Decision d = rules.decide(List.of(NOT_OWN, REQUEST));

        assertThat(d.rule()).isEqualTo("1");
        assertThat(d.disposition()).isEqualTo(Disposition.NOT_OWN_CODE);
        assertThat(d.confidence()).isEqualTo(Confidence.HIGH);
    }

    @Test
    void 규칙1_2_테스트_코드는_요청_파라미터가_닿아도_CONFIRMED가_아닌_NEEDS_REVIEW_MEDIUM() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, TEST_CODE));

        assertThat(d.rule()).isEqualTo("1-2");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(d.rationale()).startsWith("테스트 코드에 있는 경고다. 운영에 배포되는지 확인해야 한다.")
                .contains("요청 파라미터 days가 가공 없이 ${days}에 도달");
    }

    @Test
    void 빌드_산출물_규칙1이_테스트_코드_규칙1_2보다_먼저() {
        assertThat(rules.decide(List.of(REQUEST, NOT_OWN, TEST_CODE)).rule()).isEqualTo("1");
    }

    @Test
    void 규칙2_요청_파라미터가_닿고_방어_근거가_없으면_CONFIRMED_MEDIUM() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, OWN));

        assertThat(d.rule()).isEqualTo("2");
        assertThat(d.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(d.rationale()).startsWith("요청 파라미터 days가 가공 없이 ${days}에 도달")
                .endsWith("중간 방어는 아직 확인하지 않았다.");
    }

    @Test
    void 규칙3_요청_파라미터가_닿아도_방어_근거가_있으면_NEEDS_REVIEW_MEDIUM() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, DEFENSE, OWN));

        assertThat(d.rule()).isEqualTo("3");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
    }

    @Test
    void 규칙4_enum_화이트리스트면_LIKELY_FALSE_POSITIVE_HIGH() {
        CategoryRules.Decision d = rules.decide(List.of(ENUM, OWN));

        assertThat(d.rule()).isEqualTo("4");
        assertThat(d.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(d.confidence()).isEqualTo(Confidence.HIGH);
    }

    @Test
    void 규칙5_입력_출처를_모르면_NEEDS_REVIEW_LOW() {
        CategoryRules.Decision d = rules.decide(List.of(UNKNOWN, OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.LOW);
        assertThat(d.rationale()).contains("값이 가공되어 추적을 멈춤");
    }

    @Test
    void 규칙5_입력_출처_근거가_아예_없어도_NEEDS_REVIEW_LOW() {
        CategoryRules.Decision d = rules.decide(List.of(OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.rationale()).contains("① 입력 출처 근거 없음");
    }

    @Test
    void 입력_출처_RAISES와_LOWERS가_섞이면_CONFIRMED도_오탐도_아닌_규칙5() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, ENUM, OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.LOW);
    }

    @Test
    void 약한_RAISES만으로는_CONFIRMED가_되지_않는다() {
        Evidence weak = ev(Axis.INPUT_SOURCE, Effect.RAISES, Strength.WEAK, "약한 근거");

        assertThat(rules.decide(List.of(weak, OWN)).disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
    }
}
