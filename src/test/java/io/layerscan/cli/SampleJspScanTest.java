package io.layerscan.cli;

import io.layerscan.index.FilterIndex;
import io.layerscan.index.OutputContext;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * P2-2a 완료 기준의 JSP 부분: 샘플 앱의 실제 JSP에 JSP 색인 → CODE-002 → ①② 수집기 → 규칙을 돌린다.
 * Java 색인(JavaParser)은 쓰지 않으므로 JavaParser 없이도 돈다. 전체 scan은 SampleScanIntegrationTest(실제 색인)에서 본다.
 */
class SampleJspScanTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final String VIEW = "module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp";
    private static final String PRINT = "module-a-mvc/src/main/webapp/WEB-INF/views/notice/print.jsp";

    private static List<Judgment> xssJudgments() throws Exception {
        ProjectIndex index = new ProjectIndex(ROOT, SourceIndex.empty(), MapperXmlIndex.scan(ROOT),
                new ModuleLocator(ROOT), JspIndex.scan(ROOT), FilterIndex.scanWebXml(ROOT));
        return ScanRunner.standard(root -> index).judge(index).stream()
                .filter(j -> j.alert().category() == Category.XSS)
                .toList();
    }

    private static Evidence axis(Judgment judgment, Axis axis) {
        return judgment.evidences().stream().filter(e -> e.axis() == axis).findFirst().orElseThrow();
    }

    @Test
    void 세트2_세_출력이_CONFIRMED_MEDIUM이고_기본_c_out_출력에서는_경고가_없다() throws Exception {
        List<Judgment> judgments = xssJudgments();

        // 경로 순서: notice/print.jsp(c:out escapeXml="false") → notice/view.jsp 9·16행
        assertThat(judgments).extracting(j -> j.alert().location())
                .containsExactly(new FileLocation(PRINT, 10), new FileLocation(VIEW, 9), new FileLocation(VIEW, 16));
        assertThat(judgments).allSatisfy(j -> {
            assertThat(j.disposition()).isEqualTo(Disposition.CONFIRMED);
            assertThat(j.confidence()).isEqualTo(Confidence.MEDIUM);
            assertThat(j.alert().module()).isEqualTo("module-a-mvc");
            Evidence input = axis(j, Axis.INPUT_SOURCE);
            assertThat(input.effect()).isEqualTo(Effect.RAISES);
            assertThat(input.strength()).isEqualTo(Strength.STRONG);
            assertThat(input.scope()).isEqualTo(ContextScope.LINE);
            assertThat(input.summary()).contains("param.title");
            assertThat(axis(j, Axis.OUTPUT_CONTEXT).effect()).isEqualTo(Effect.RAISES);
            assertThat(axis(j, Axis.OUTPUT_CONTEXT).strength()).isEqualTo(Strength.STRONG);
            // ③ (11/30): 모듈 A에 CommonXssFilter(/board/*)가 있지만 JSP 경고는 요청 경로를 몰라 판정에 쓰이지 않는다
            Evidence defense = axis(j, Axis.DEFENSE);
            assertThat(defense.effect()).isEqualTo(Effect.UNKNOWN);
            assertThat(defense.strength()).isEqualTo(Strength.WEAK);
            assertThat(defense.summary()).isEqualTo("필터 CommonXssFilter 등록됨 (범위 /board/*), "
                    + "이 경고의 요청 경로가 범위 안인지 확인 안 됨");
        });
        assertThat(axis(judgments.get(0), Axis.OUTPUT_CONTEXT).summary())
                .isEqualTo("HTML 본문에 이스케이프 없이 출력 (c:out escapeXml=\"false\")");
        assertThat(axis(judgments.get(1), Axis.OUTPUT_CONTEXT).summary()).startsWith(OutputContext.SCRIPT_STRING.label());
        assertThat(axis(judgments.get(2), Axis.OUTPUT_CONTEXT).summary()).startsWith(OutputContext.HTML_BODY.label());
    }
}
