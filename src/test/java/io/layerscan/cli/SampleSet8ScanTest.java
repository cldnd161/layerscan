package io.layerscan.cli;

import io.layerscan.index.FilterIndex;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.HandlerInfo;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.index.SourceIndex.ReturnPoint;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 세트 8 실제 경고 흐름 (P2-2b-B): CODE-002(@ResponseBody) 탐지기 → ①②③⑤ 수집기 → XSS 규칙표.
 *
 * <p>JavaParser가 필요한 핸들러 색인만 손으로 짠다: 두 preview 메서드 원문(BoardController.java 34~38,
 * AuthPreviewController.java 13~17)에서 JavaSourceIndexer가 만들어야 할 값 그대로다. Mapper XML·JSP·web.xml은 실제 파일,
 * 모듈 B의 FilterRegistrationBean은 WebConfig.java 그대로 손으로 만든다. 실제 색인으로 보는 확인은
 * SampleScanIntegrationTest(실제 색인)에서 한다.</p>
 */
class SampleSet8ScanTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final String A = "module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/BoardController.java";
    private static final String B = "module-b-auth/src/main/java/io/layerscan/sample/auth/AuthPreviewController.java";
    private static final String RETURN_TEXT = "\"<div class=\\\"preview\\\">\" + name + \"</div>\"";

    private static HandlerInfo preview(String owner, String path, int start, int paramLine, int returnLine,
                                       String requestPath) {
        MethodInfo method = new MethodInfo(owner, "preview",
                List.of(new ParamInfo("name", "java.lang.String", Map.of("RequestParam", "name"), paramLine)),
                Set.of("GetMapping", "ResponseBody"), path, start, start + 4);
        return new HandlerInfo(method, requestPath, true, "text/html;charset=UTF-8", "String",
                List.of(new ReturnPoint(returnLine, RETURN_TEXT, List.of("name"), List.of("name"))));
    }

    private static List<Judgment> judge() throws Exception {
        ProjectIndex index = index();
        return ScanRunner.standard(root -> index).judge(index);
    }

    /** 세트 1·8 7건이 나오는 색인 (JDK만). SampleOutputFormatTest도 쓴다. */
    static ProjectIndex index() throws Exception {
        SourceIndex sources = new SourceIndex(List.of(), List.of(), List.of(), List.of(
                preview("io.layerscan.sample.groupware.board.BoardController", A, 34, 36, 37, "/board/preview"),
                preview("io.layerscan.sample.auth.AuthPreviewController", B, 13, 15, 16, "/auth/preview")),
                new SourceIndex.Stats(0, 0, 0, 0));
        FilterIndex filters = FilterIndex.scanWebXml(ROOT).with(List.of(new FilterIndex.RegisteredFilter(
                "module-b-auth", "RequestLoggingFilter", List.of("/*"), false,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN,
                new FileLocation("module-b-auth/src/main/java/io/layerscan/sample/auth/config/WebConfig.java", 12))));
        return new ProjectIndex(ROOT, sources, MapperXmlIndex.scan(ROOT), new ModuleLocator(ROOT),
                JspIndex.scan(ROOT), filters);
    }

    private static Judgment at(List<Judgment> judgments, String path, int line) {
        return judgments.stream().filter(j -> j.alert().location().equals(new FileLocation(path, line)))
                .findFirst().orElseThrow();
    }

    private static Evidence axis(Judgment judgment, Axis axis) {
        return judgment.evidences().stream().filter(e -> e.axis() == axis).findFirst().orElseThrow();
    }

    @Test
    void 경고는_기존_5건과_세트8_두_건으로_모두_7건() throws Exception {
        List<Judgment> judgments = judge();

        assertThat(judgments).hasSize(7);
        assertThat(judgments).filteredOn(j -> j.alert().category() == Category.XSS)
                .extracting(j -> j.alert().location().display())
                .containsExactlyInAnyOrder(
                        "module-a-mvc/src/main/webapp/WEB-INF/views/notice/print.jsp:10",
                        "module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp:9",
                        "module-a-mvc/src/main/webapp/WEB-INF/views/notice/view.jsp:16",
                        A + ":37", B + ":16");
    }

    @Test
    void 모듈_A_board_preview는_LIKELY_FALSE_POSITIVE_MEDIUM() throws Exception {
        Judgment a = at(judge(), A, 37);

        assertThat(a.alert().module()).isEqualTo("module-a-mvc");
        assertThat(a.alert().source()).isEqualTo("builtin:CODE-002");
        assertThat(axis(a, Axis.INPUT_SOURCE).effect()).isEqualTo(Effect.RAISES);
        assertThat(axis(a, Axis.INPUT_SOURCE).strength()).isEqualTo(Strength.STRONG);
        assertThat(axis(a, Axis.OUTPUT_CONTEXT).effect()).isEqualTo(Effect.RAISES);
        assertThat(axis(a, Axis.OUTPUT_CONTEXT).strength()).isEqualTo(Strength.STRONG);
        assertThat(axis(a, Axis.OUTPUT_CONTEXT).summary())
                .isEqualTo("HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력");
        assertThat(axis(a, Axis.DEFENSE).effect()).isEqualTo(Effect.LOWERS);
        assertThat(axis(a, Axis.DEFENSE).strength()).isEqualTo(Strength.STRONG);
        assertThat(axis(a, Axis.DEFENSE).summary()).contains("범위 /board/*");
        assertThat(a.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(a.confidence()).isEqualTo(Confidence.MEDIUM);
    }

    @Test
    void 모듈_B_auth_preview는_CONFIRMED_MEDIUM() throws Exception {
        Judgment b = at(judge(), B, 16);

        assertThat(b.alert().module()).isEqualTo("module-b-auth");
        assertThat(axis(b, Axis.DEFENSE).effect()).isEqualTo(Effect.RAISES);
        assertThat(axis(b, Axis.DEFENSE).strength()).isEqualTo(Strength.WEAK);
        assertThat(b.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(b.confidence()).isEqualTo(Confidence.MEDIUM);
        // 소명 초안: XssRules 3행 틀 "<①>가 <②>. 중간 방어: ③ 근거 참고." (조사 처리는 MVP 이후)
        assertThat(b.rationale())
                .isEqualTo("요청 값 name가 HTML 응답(produces=text/html;charset=UTF-8)에 이스케이프 없이 출력. 중간 방어: ③ 근거 참고.");
    }
}
