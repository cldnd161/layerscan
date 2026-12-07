package io.layerscan.cli;

import io.layerscan.evidence.DefenseCollector;
import io.layerscan.evidence.DefenseCatalog;
import io.layerscan.evidence.OutputSite;
import io.layerscan.evidence.OwnershipCollector;
import io.layerscan.index.FilterIndex;
import io.layerscan.index.OutputContext;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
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
import io.layerscan.model.Strength;
import io.layerscan.triage.TriageEngine;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 세트 8: 같은 출력 코드가 모듈 A(web.xml에 CommonXssFilter /board/*)에서는 오탐, 모듈 B(로깅 필터만)에서는 정탐.
 *
 * <p>Java 출력 경고(@ResponseBody)는 P2-2b-B에서 만든다. 지금은 두 preview 메서드 위치에 경고를 직접 만들고,
 * ① RAISES·② HTML_BODY 근거를 붙인 뒤 ③ 수집기와 규칙표만 실제로 돌린다.</p>
 *
 * <p>모듈 A의 필터는 샘플 앱의 실제 web.xml을 읽는다(JDK). 모듈 B의 FilterRegistrationBean은 JavaParser가 필요해서
 * 여기서는 WebConfig.java 12~14행에 적힌 그대로(setFilter(new RequestLoggingFilter()), addUrlPatterns("/*"))
 * 손으로 만든다. 실제 BootFilterScanner로 읽는 확인은 SampleScanIntegrationTest(실제 색인)에서 한다.</p>
 */
class SampleSet8DefenseTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final String A_CONTROLLER =
            "module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/BoardController.java";
    private static final String B_CONTROLLER =
            "module-b-auth/src/main/java/io/layerscan/sample/auth/AuthPreviewController.java";
    private static final Map<String, String> REQUEST_PATHS = Map.of(
            "set8:a", "/board/preview",
            "set8:b", "/auth/preview");

    private static Alert alert(String id, String path, int line, String module) {
        return new Alert(id, "test:manual", Category.XSS, "CWE-79", new FileLocation(path, line),
                "preview가 요청 파라미터 name을 HTML로 출력", module);
    }

    private static Judgment judge(Alert alert) throws Exception {
        FilterIndex filters = FilterIndex.scanWebXml(ROOT).with(List.of(new FilterIndex.RegisteredFilter(
                "module-b-auth", "RequestLoggingFilter", List.of("/*"), false,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN,
                new FileLocation("module-b-auth/src/main/java/io/layerscan/sample/auth/config/WebConfig.java", 12))));
        ProjectIndex index = new ProjectIndex(ROOT, SourceIndex.empty(),
                new MapperXmlIndex(List.of(), List.of(), 0, List.of()), new ModuleLocator(ROOT),
                JspIndex.empty(), filters);
        OutputSite.Resolver set8 = (a, i) -> Optional.ofNullable(REQUEST_PATHS.get(a.id()))
                .map(p -> new OutputSite(p, OutputContext.HTML_BODY));

        List<Evidence> evidences = new ArrayList<>();
        evidences.add(new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 name이 가공 없이 출력됨", alert.location(), ContextScope.LINE, List.of()));
        evidences.add(new Evidence(Axis.OUTPUT_CONTEXT, Effect.RAISES, Strength.STRONG,
                "HTML 본문에 이스케이프 없이 출력 (text/html @ResponseBody)", alert.location(), ContextScope.FILE,
                List.of()));
        evidences.addAll(new DefenseCollector(DefenseCatalog.load(), List.of(set8)).collect(alert, index));
        evidences.addAll(new OwnershipCollector().collect(alert, index));
        return new TriageEngine().triage(alert, evidences);
    }

    private static Evidence defense(Judgment judgment) {
        return judgment.evidences().stream().filter(e -> e.axis() == Axis.DEFENSE).findFirst().orElseThrow();
    }

    @Test
    void 모듈_A_board_preview는_web_xml의_CommonXssFilter가_덮어_LIKELY_FALSE_POSITIVE_MEDIUM() throws Exception {
        Judgment judgment = judge(alert("set8:a", A_CONTROLLER, 37, "module-a-mvc"));

        Evidence defense = defense(judgment);
        assertThat(defense.effect()).isEqualTo(Effect.LOWERS);
        assertThat(defense.strength()).isEqualTo(Strength.STRONG);
        assertThat(defense.summary()).isEqualTo("모듈 module-a-mvc에 XSS 필터 CommonXssFilter 등록, 범위 /board/*");
        assertThat(defense.location().display()).isEqualTo("module-a-mvc/src/main/webapp/WEB-INF/web.xml:39");
        assertThat(judgment.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(judgment.confidence()).isEqualTo(Confidence.MEDIUM);
    }

    @Test
    void 모듈_B_auth_preview는_로깅_필터만_있어_CONFIRMED_MEDIUM() throws Exception {
        Judgment judgment = judge(alert("set8:b", B_CONTROLLER, 16, "module-b-auth"));

        Evidence defense = defense(judgment);
        assertThat(defense.effect()).isEqualTo(Effect.RAISES);
        assertThat(defense.strength()).isEqualTo(Strength.WEAK);
        assertThat(defense.summary()).contains("모듈 module-b-auth에서 XSS 필터 등록 확인 안 됨")
                .contains("RequestLoggingFilter)는 방어 목록에 없음");
        assertThat(judgment.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(judgment.confidence()).isEqualTo(Confidence.MEDIUM);
    }
}
