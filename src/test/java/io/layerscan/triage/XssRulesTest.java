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

class XssRulesTest {

    private final XssRules rules = new XssRules();

    private static Evidence ev(Axis axis, Effect effect, Strength strength, String summary) {
        return new Evidence(axis, effect, strength, summary, new FileLocation("a/view.jsp", 9), ContextScope.LINE,
                List.of());
    }

    private static final Evidence OWN = ev(Axis.OWNERSHIP, Effect.RAISES, Strength.WEAK, "판단 대상인 자사 소스 (src/main/)");
    private static final Evidence NOT_OWN = ev(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG, "빌드 산출물·외부 코드 경로 (build/)");
    private static final Evidence TEST_CODE = ev(Axis.OWNERSHIP, Effect.LOWERS, Strength.WEAK, "테스트 코드 (운영 배포 대상 아님)");
    private static final Evidence REQUEST = ev(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
            "요청 값 param.title (요청 파라미터 title)");
    private static final Evidence CONSTANT = ev(Axis.INPUT_SOURCE, Effect.LOWERS, Strength.STRONG, "상수 ('안내')");
    private static final Evidence MODEL = ev(Axis.INPUT_SOURCE, Effect.UNKNOWN, Strength.WEAK,
            "모델 속성 - 컨트롤러 추적은 이번 범위 밖 (notice.title)");
    private static final Evidence SCRIPT = ev(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG,
            "script 안 JS 문자열에 이스케이프 없이 출력");
    private static final Evidence JSON = ev(Axis.OUTPUT_CONTEXT, Effect.LOWERS, Strength.STRONG,
            "@ResponseBody JSON 응답");
    private static final Evidence FILTER = ev(Axis.DEFENSE, Effect.LOWERS, Strength.STRONG,
            "모듈 app에 XSS 필터 CommonXssFilter 등록, 범위 /board/*");
    private static final Evidence WEAK_FILTER = ev(Axis.DEFENSE, Effect.LOWERS, Strength.WEAK,
            "모듈 app에 XSS 필터 CommonXssFilter 등록, 범위 /* - 맥락에 맞지 않을 수 있는 방어 (script 안 JS 문자열)");
    private static final Evidence BODY = ev(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG,
            "HTML 본문에 이스케이프 없이 출력");

    @Test
    void 규칙1_빌드_산출물은_NOT_OWN_CODE_HIGH() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, SCRIPT, NOT_OWN));

        assertThat(d.rule()).isEqualTo("1");
        assertThat(d.disposition()).isEqualTo(Disposition.NOT_OWN_CODE);
        assertThat(d.confidence()).isEqualTo(Confidence.HIGH);
    }

    @Test
    void 규칙1_2_테스트_코드는_NEEDS_REVIEW_MEDIUM() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, SCRIPT, TEST_CODE));

        assertThat(d.rule()).isEqualTo("1-2");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
    }

    @Test
    void 규칙2_출력_맥락이_HTML이_아니면_LIKELY_FALSE_POSITIVE_HIGH() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, JSON, OWN));

        assertThat(d.rule()).isEqualTo("2");
        assertThat(d.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(d.confidence()).isEqualTo(Confidence.HIGH);
    }

    @Test
    void 규칙3_요청_값이_HTML_맥락에_닿으면_CONFIRMED_MEDIUM() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, SCRIPT, OWN));

        assertThat(d.rule()).isEqualTo("3");
        assertThat(d.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(d.rationale()).isEqualTo("요청 값 param.title (요청 파라미터 title)가 "
                + "script 안 JS 문자열에 이스케이프 없이 출력. 중간 방어는 아직 확인하지 않았다.");
    }

    @Test
    void 규칙4_상수만_출력하면_LIKELY_FALSE_POSITIVE_HIGH() {
        CategoryRules.Decision d = rules.decide(List.of(CONSTANT, SCRIPT, OWN));

        assertThat(d.rule()).isEqualTo("4");
        assertThat(d.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
    }

    @Test
    void 규칙5_모델_속성이면_NEEDS_REVIEW_LOW() {
        CategoryRules.Decision d = rules.decide(List.of(MODEL, SCRIPT, OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.LOW);
        assertThat(d.rationale()).contains("모델 속성").contains("script 안 JS 문자열");
    }

    @Test
    void 요청_값만_있고_출력_맥락_근거가_없으면_CONFIRMED가_아닌_규칙5() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.rationale()).contains("② 출력 맥락 근거 없음");
    }

    @Test
    void 맥락에_맞지_않을_수_있는_방어_LOWERS_WEAK는_CONFIRMED도_오탐도_아닌_규칙5() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, SCRIPT, WEAK_FILTER, OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
    }

    @Test
    void 규칙2_2_범위_맥락에_맞는_XSS_필터가_있으면_LIKELY_FALSE_POSITIVE_MEDIUM() {
        CategoryRules.Decision d = rules.decide(List.of(REQUEST, BODY, FILTER, OWN));

        assertThat(d.rule()).isEqualTo("2-2");
        assertThat(d.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(d.rationale()).startsWith("모듈 app에 XSS 필터 CommonXssFilter 등록, 범위 /board/* (a/view.jsp:9). ")
                .contains("필터 구현 내용은 확인하지 않았다");
    }

    @Test
    void 모델_속성_UNKNOWN은_요청_필터를_거치지_않으므로_XSS_필터가_있어도_규칙5_NEEDS_REVIEW() {
        CategoryRules.Decision d = rules.decide(List.of(MODEL, BODY, FILTER, OWN));

        assertThat(d.rule()).isEqualTo("5");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
    }

    @Test
    void 방어_근거가_UNKNOWN이거나_RAISES면_기존_3행_CONFIRMED_그대로() {
        Evidence unknown = ev(Axis.DEFENSE, Effect.UNKNOWN, Strength.WEAK, "필터 등록됨, 요청 경로 모름");
        Evidence missing = ev(Axis.DEFENSE, Effect.RAISES, Strength.WEAK, "XSS 필터 등록 확인 안 됨");

        assertThat(rules.decide(List.of(REQUEST, SCRIPT, unknown, OWN)).rule()).isEqualTo("3");
        assertThat(rules.decide(List.of(REQUEST, SCRIPT, missing, OWN)).rule()).isEqualTo("3");
    }

    @Test
    void 규칙3_소명은_방어_근거가_있으면_근거_참고_없으면_기존_문장() {
        Evidence unknown = ev(Axis.DEFENSE, Effect.UNKNOWN, Strength.WEAK, "필터 등록됨, 요청 경로 모름");

        assertThat(rules.decide(List.of(REQUEST, SCRIPT, unknown, OWN)).rationale())
                .endsWith(". 중간 방어: ③ 근거 참고.")
                .doesNotContain("아직 확인하지 않았다");
        assertThat(rules.decide(List.of(REQUEST, SCRIPT, OWN)).rationale())
                .endsWith(". 중간 방어는 아직 확인하지 않았다.");
    }

    @Test
    void 입력_출처_RAISES와_LOWERS가_섞이면_규칙5() {
        assertThat(rules.decide(List.of(REQUEST, CONSTANT, SCRIPT, OWN)).rule()).isEqualTo("5");
    }
}
