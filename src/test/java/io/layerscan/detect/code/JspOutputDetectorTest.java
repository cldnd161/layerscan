package io.layerscan.detect.code;

import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class JspOutputDetectorTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/modules");
    private static final String JSP = "app/src/main/webapp/WEB-INF/views/item.jsp";

    private static ProjectIndex index() throws Exception {
        return new ProjectIndex(ROOT, SourceIndex.empty(), new MapperXmlIndex(List.of(), List.of(), 0, List.of()),
                new ModuleLocator(ROOT), JspIndex.scan(ROOT));
    }

    @Test
    void 출력_지점_하나마다_CODE_002_경고를_낸다() throws Exception {
        List<Alert> alerts = new JspOutputDetector().detect(index());

        assertThat(alerts).hasSize(2);
        Alert first = alerts.get(0);
        assertThat(first.source()).isEqualTo("builtin:CODE-002");
        assertThat(first.category()).isEqualTo(Category.XSS);
        assertThat(first.cwe()).isEqualTo("CWE-79");
        assertThat(first.location()).isEqualTo(new FileLocation(JSP, 4));
        assertThat(first.module()).isEqualTo("app");
        assertThat(first.message()).isEqualTo("JSP가 ${param.style}를 이스케이프 없이 출력한다 (HTML 속성값)");
    }

    @Test
    void 같은_줄의_출력_두_개는_id가_다르고_각각_되찾는다() throws Exception {
        ProjectIndex index = index();
        List<Alert> alerts = new JspOutputDetector().detect(index);

        assertThat(alerts).extracting(Alert::id).doesNotHaveDuplicates();
        assertThat(JspOutputDetector.refOf(alerts.get(1), index.jsps()))
                .hasValueSatisfying(p -> assertThat(p.raw()).isEqualTo("${param.note}"));
    }

    @Test
    void c_out_속성만_있는_줄에서는_경고가_없다() throws Exception {
        assertThat(new JspOutputDetector().detect(index()))
                .noneMatch(a -> a.location().equals(new FileLocation(JSP, 3)));
    }

    @Test
    void 다른_출처의_경고는_되찾지_않는다() throws Exception {
        ProjectIndex index = index();
        Alert external = new Alert("x", "sarif:semgrep", Category.XSS, "CWE-79", new FileLocation(JSP, 4), "외부", "app");

        assertThat(JspOutputDetector.refOf(external, index.jsps())).isEmpty();
    }
}
