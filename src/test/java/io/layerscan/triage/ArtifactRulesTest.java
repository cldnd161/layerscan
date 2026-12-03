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

/** ARTIFACT(DEP-001) 규칙표 1~4행. */
class ArtifactRulesTest {

    private static final FileLocation AT = FileLocation.of("deploy/static/a.zip");

    private static Evidence ownership(Effect effect, Strength strength, String summary) {
        return new Evidence(Axis.OWNERSHIP, effect, strength, summary, AT, ContextScope.DEPLOY, List.of());
    }

    private static Evidence control(Effect effect, Strength strength, String summary) {
        return new Evidence(Axis.CONTROL, effect, strength, summary, AT, ContextScope.DEPLOY, List.of());
    }

    private static CategoryRules.Decision decide(Evidence... evidences) {
        return new ArtifactRules().decide(List.of(evidences));
    }

    @Test
    void 행1_원본_옆_사전_압축본은_LIKELY_FALSE_POSITIVE_HIGH() {
        CategoryRules.Decision d = decide(ownership(Effect.LOWERS, Strength.STRONG, "원본 app.js 옆의 사전 압축본"),
                control(Effect.RAISES, Strength.STRONG, "nginx가 정적 파일로 그대로 서빙 (…)"));

        assertThat(d.rule()).isEqualTo("1");
        assertThat(d.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(d.confidence()).isEqualTo(Confidence.HIGH);
        assertThat(d.rationale()).isEqualTo("원본 app.js 옆의 사전 압축본. 빌드 산출물로 보인다.");
    }

    @Test
    void 행2_nginx_차단은_CONTROLLED_ELSEWHERE_MEDIUM() {
        CategoryRules.Decision d = decide(ownership(Effect.RAISES, Strength.STRONG, "백업·덤프 성격의 파일 (…)"),
                control(Effect.LOWERS, Strength.STRONG, "nginx가 접근 차단 (X)"));

        assertThat(d.rule()).isEqualTo("2");
        assertThat(d.disposition()).isEqualTo(Disposition.CONTROLLED_ELSEWHERE);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(d.rationale())
                .isEqualTo("nginx가 접근 차단 (X) (deploy/static/a.zip). 파일은 남아 있으나 외부에서 내려받을 수 없다. 실제 응답은 확인하지 않았다.");
    }

    @Test
    void 행3_백업_파일을_그대로_서빙하면_CONFIRMED_MEDIUM() {
        CategoryRules.Decision d = decide(ownership(Effect.RAISES, Strength.STRONG, "백업·덤프 성격의 파일 (A)"),
                control(Effect.RAISES, Strength.STRONG, "nginx가 정적 파일로 그대로 서빙 (B)"));

        assertThat(d.rule()).isEqualTo("3");
        assertThat(d.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(d.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(d.rationale())
                .isEqualTo("백업·덤프 성격의 파일 (A)이고 nginx가 정적 파일로 그대로 서빙 (B) (deploy/static/a.zip). 외부에서 내려받을 수 있다.");
    }

    @Test
    void 행4_서빙_여부를_모르면_NEEDS_REVIEW_LOW() {
        CategoryRules.Decision d = decide(ownership(Effect.RAISES, Strength.STRONG, "백업·덤프 성격의 파일 (A)"),
                control(Effect.UNKNOWN, Strength.WEAK, "웹서버 설정이 주어지지 않음"));

        assertThat(d.rule()).isEqualTo("4");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(d.confidence()).isEqualTo(Confidence.LOW);
        assertThat(d.rationale()).isEqualTo(
                "파일 성격·서빙 여부를 확정하지 못했다 (백업·덤프 성격의 파일 (A) / 웹서버 설정이 주어지지 않음). 사람이 직접 확인해야 한다.");
    }

    @Test
    void 용도_모르는_압축_파일은_서빙돼도_CONFIRMED가_아니다() {
        CategoryRules.Decision d = decide(ownership(Effect.RAISES, Strength.WEAK, "용도를 알 수 없는 압축 파일"),
                control(Effect.RAISES, Strength.STRONG, "nginx가 정적 파일로 그대로 서빙 (B)"));

        assertThat(d.rule()).isEqualTo("4");
        assertThat(d.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
    }

    @Test
    void 약한_차단은_CONTROLLED_ELSEWHERE가_아니다() {
        CategoryRules.Decision d = decide(ownership(Effect.RAISES, Strength.STRONG, "백업·덤프 성격의 파일 (A)"),
                control(Effect.LOWERS, Strength.WEAK, "nginx가 접근 차단 (X) - server 블록 2개 중 첫 번째만 봄"));

        assertThat(d.rule()).isEqualTo("4");
    }
}
