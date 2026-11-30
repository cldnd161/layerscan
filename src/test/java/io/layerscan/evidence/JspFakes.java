package io.layerscan.evidence;

import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.model.Alert;

import java.nio.file.Path;
import java.util.List;

/** JSP 한 개만 있는 테스트용 색인과, 그 JSP에서 CODE-002가 낸 경고. */
final class JspFakes {

    static final String PATH = "app/src/main/webapp/WEB-INF/views/t.jsp";

    private JspFakes() {
    }

    static ProjectIndex index(String jsp) {
        Path root = Path.of("no-such-fake-root");
        return new ProjectIndex(root, SourceIndex.empty(), new MapperXmlIndex(List.of(), List.of(), 0, List.of()),
                new ModuleLocator(root), new JspIndex(JspIndex.parse(PATH, jsp), 1));
    }

    /** 그 색인의 첫 CODE-002 경고. */
    static Alert firstAlert(ProjectIndex index) {
        return new JspOutputDetector().detect(index).get(0);
    }
}
