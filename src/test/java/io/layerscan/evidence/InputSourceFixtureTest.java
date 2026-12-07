package io.layerscan.evidence;

import io.layerscan.detect.code.SqlDollarDetector;
import io.layerscan.index.DefaultProjectIndexer;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 축 ① 입력 출처를 실제 소스(픽스처 프로젝트)로 확인한다. JavaParser가 필요하므로 JavaParser가 있는 환경에서 돈다.
 * 손으로 짠 색인으로 분류 규칙만 보는 테스트는 InputSourceCollectorTest다.
 */
class InputSourceFixtureTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/sqli-project");
    private static final String JAVA = "shop/src/main/java/demo/shop/";
    private static final String XML = "shop/src/main/resources/mapper/ItemMapper.xml";

    private static ProjectIndex index;

    private static synchronized ProjectIndex index() throws IOException {
        if (index == null) {
            index = new DefaultProjectIndexer().index(ROOT);
        }
        return index;
    }

    /** Mapper 요소 id로 그 ${}의 근거를 구한다. */
    private static Evidence evidenceFor(String statementId) throws IOException {
        ProjectIndex project = index();
        Alert alert = new SqlDollarDetector().detect(project).stream()
                .filter(a -> a.message().endsWith("(ItemMapper." + statementId + ")"))
                .findFirst().orElseThrow();
        return new InputSourceCollector().collect(alert, project).get(0);
    }

    @Test
    void 컨트롤러_RequestParam이_서비스를_그대로_거쳐_Mapper에_닿으면_RAISES_STRONG_CALLERS_trace_4단계() throws IOException {
        Evidence evidence = evidenceFor("findByKeyword");

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.scope()).isEqualTo(ContextScope.CALLERS);
        assertThat(evidence.location()).isEqualTo(new FileLocation(JAVA + "ItemController.java", 14));
        assertThat(evidence.trace()).extracting(TraceStep::location).containsExactly(
                new FileLocation(XML, 4),
                new FileLocation(JAVA + "ItemMapper.java", 9),
                new FileLocation(JAVA + "ItemService.java", 10),
                new FileLocation(JAVA + "ItemController.java", 15));
    }

    @Test
    void enum_column_대입값은_LOWERS_FILE() throws IOException {
        Evidence evidence = evidenceFor("listSorted");

        assertThat(evidence.effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidence.strength()).isEqualTo(Strength.STRONG);
        assertThat(evidence.scope()).isEqualTo(ContextScope.FILE);
        assertThat(evidence.location()).isEqualTo(new FileLocation(JAVA + "ItemService.java", 15));
    }

    @Test
    void 리터럴로_초기화한_static_final_상수는_LOWERS() throws IOException {
        assertThat(evidenceFor("listFrom").effect()).isEqualTo(Effect.LOWERS);
    }

    @Test
    void 문자열을_연결하면_UNKNOWN이고_찾은_호출부는_남긴다() throws IOException {
        Evidence evidence = evidenceFor("findRecent");

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.summary()).contains("값이 가공되어 추적을 멈춤");
        assertThat(evidence.trace()).extracting(TraceStep::location)
                .contains(new FileLocation(JAVA + "ItemService.java", 24));
    }

    @Test
    void 호출부가_없으면_UNKNOWN() throws IOException {
        Evidence evidence = evidenceFor("unused");

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.summary()).contains("호출부를 찾지 못함");
    }

    @Test
    void 핸들러까지_4단계면_UNKNOWN() throws IOException {
        Evidence evidence = evidenceFor("deep");

        assertThat(evidence.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(evidence.summary()).contains("추적 한도 3단계 초과");
    }

    @Test
    void 호출부_2개_중_하나가_요청_파라미터면_RAISES() throws IOException {
        Evidence evidence = evidenceFor("shared");

        assertThat(evidence.effect()).isEqualTo(Effect.RAISES);
        assertThat(evidence.summary()).contains("호출부 2개 중 하나");
    }

    @Test
    void 호출부_2개가_모두_enum이면_LOWERS() throws IOException {
        Evidence evidence = evidenceFor("bothEnum");

        assertThat(evidence.effect()).isEqualTo(Effect.LOWERS);
        assertThat(evidence.summary()).contains("호출부 2개 모두");
    }

    @Test
    void 경고의_모듈은_빌드_파일이_있는_폴더() throws IOException {
        ProjectIndex project = index();

        assertThat(new SqlDollarDetector().detect(project)).allMatch(a -> "shop".equals(a.module()));
    }
}
