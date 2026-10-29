package io.layerscan.evidence;

import io.layerscan.index.ProjectIndex;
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
import io.layerscan.model.UrlLocation;
import io.layerscan.triage.TriageEngine;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class OwnershipCollectorTest {

    private final OwnershipCollector collector = new OwnershipCollector();
    private final ProjectIndex index = new FakeIndex().build();

    private static Alert alertAt(Location location) {
        return new Alert("a", "builtin:CODE-001", Category.SQLI, "CWE-89", location, "테스트", null);
    }

    private Evidence one(String path) {
        List<Evidence> evidences = collector.collect(alertAt(new FileLocation(path, 3)), index);
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.OWNERSHIP);
        return evidences.get(0);
    }

    @Test
    void build_아래_파일은_LOWERS_STRONG이고_NOT_OWN_CODE로_판정된다() {
        Alert alert = alertAt(new FileLocation("module-a/build/resources/main/mapper/ItemMapper.xml", 8));
        List<Evidence> evidences = collector.collect(alert, index);

        assertThat(evidences.get(0).effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidences.get(0).strength()).isEqualTo(Strength.STRONG);
        assertThat(new TriageEngine().triage(alert, evidences).disposition()).isEqualTo(Disposition.NOT_OWN_CODE);
    }

    @Test
    void 빌드_산출물과_외부_코드_경로를_모두_알아본다() {
        for (String path : List.of("target/classes/a.xml", "app/out/production/a.xml", "build/generated/A.java",
                "web/node_modules/lib/a.js", "app/src/main/webapp/WEB-INF/lib/x.jar", "home/.gradle/caches/a.xml")) {
            assertThat(one(path).effect()).as(path).isEqualTo(Effect.LOWERS);
        }
    }

    @Test
    void src_main_아래_자사_소스는_RAISES_WEAK이고_NOT_OWN_CODE로_빼지_않는다() {
        Alert alert = alertAt(new FileLocation("module-a/src/main/resources/mapper/ItemMapper.xml", 8));
        List<Evidence> evidences = collector.collect(alert, index);

        assertThat(evidences.get(0).effect()).isEqualTo(Effect.RAISES);
        assertThat(evidences.get(0).strength()).isEqualTo(Strength.WEAK);
        assertThat(new TriageEngine().triage(alert, evidences).disposition()).isNotEqualTo(Disposition.NOT_OWN_CODE);
    }

    @Test
    void src_test_아래_코드는_요청_파라미터가_닿아도_NEEDS_REVIEW_MEDIUM() {
        Alert alert = alertAt(new FileLocation(
                "src/test/resources/fixtures/shop/src/main/resources/mapper/ItemMapper.xml", 8));
        List<Evidence> evidences = new ArrayList<>(collector.collect(alert, index));
        evidences.add(new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 days가 가공 없이 ${days}에 도달", alert.location(),
                ContextScope.CALLERS, List.of()));

        assertThat(evidences.get(0).effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidences.get(0).strength()).isEqualTo(Strength.WEAK);
        assertThat(evidences.get(0).summary()).isEqualTo("테스트 코드 (운영 배포 대상 아님)");
        Judgment judgment = new TriageEngine().triage(alert, evidences);
        assertThat(judgment.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(judgment.confidence()).isEqualTo(Confidence.MEDIUM);
    }

    @Test
    void 경로_중간의_test_폴더는_테스트_코드로_보지_않는다() {
        assertThat(one("app/src/main/java/demo/test/ItemQuery.java").effect()).isEqualTo(Effect.RAISES);
        assertThat(one("app/src/main/resources/mapper/test/ItemMapper.xml").effect()).isEqualTo(Effect.RAISES);
        assertThat(one("testapp/src/main/java/demo/A.java").effect()).isEqualTo(Effect.RAISES);
    }

    @Test
    void 이름에_out이_들어간_폴더를_빌드_산출물로_오인하지_않는다() {
        assertThat(one("app/src/main/webapp/layout/a.jsp").effect()).isEqualTo(Effect.RAISES);
        assertThat(one("app/src/main/java/demo/rebuild/A.java").effect()).isEqualTo(Effect.RAISES);
    }

    @Test
    void 판단할_수_없는_경로는_UNKNOWN이고_URL은_다루지_않는다() {
        assertThat(one("scripts/init.xml").effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(collector.collect(alertAt(new UrlLocation("http://localhost:8081/login")), index)).isEmpty();
    }
}
