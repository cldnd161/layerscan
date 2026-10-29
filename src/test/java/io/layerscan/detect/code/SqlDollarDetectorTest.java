package io.layerscan.detect.code;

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

class SqlDollarDetectorTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/modules");

    private static ProjectIndex index() throws Exception {
        return new ProjectIndex(ROOT, SourceIndex.empty(), MapperXmlIndex.scan(ROOT), new ModuleLocator(ROOT));
    }

    @Test
    void 달러_치환_하나마다_CODE_001_경고를_낸다() throws Exception {
        List<Alert> alerts = new SqlDollarDetector().detect(index());

        Alert item = alerts.stream().filter(a -> a.module() != null).findFirst().orElseThrow();
        assertThat(item.source()).isEqualTo("builtin:CODE-001");
        assertThat(item.category()).isEqualTo(Category.SQLI);
        assertThat(item.cwe()).isEqualTo("CWE-89");
        assertThat(item.location()).isEqualTo(new FileLocation("app/src/main/resources/mapper/ItemMapper.xml", 5));
        assertThat(item.module()).isEqualTo("app");
        assertThat(item.message()).isEqualTo("MyBatis ${sortColumn}는 값을 SQL에 그대로 이어 붙인다 (ItemMapper.listSorted)");
    }

    @Test
    void 샵_바인딩만_있는_Mapper에서는_경고가_없다() throws Exception {
        List<Alert> alerts = new SqlDollarDetector().detect(index());

        assertThat(alerts).extracting(a -> a.location().display())
                .containsExactly("app/src/main/resources/mapper/ItemMapper.xml:5", "loose/LooseMapper.xml:3")
                .noneMatch(d -> d.contains("OrderMapper"));
    }

    @Test
    void 경고에서_달러_치환을_되찾는다() throws Exception {
        ProjectIndex index = index();
        Alert alert = new SqlDollarDetector().detect(index).get(0);

        assertThat(SqlDollarDetector.refOf(alert, index.mappers()))
                .hasValueSatisfying(ref -> assertThat(ref.name()).isEqualTo("sortColumn"));
    }

    @Test
    void 다른_출처의_SQLI_경고는_되찾지_않는다() throws Exception {
        ProjectIndex index = index();
        Alert external = new Alert("semgrep-1", "sarif:semgrep", Category.SQLI, "CWE-89",
                new FileLocation("app/src/main/resources/mapper/ItemMapper.xml", 5), "외부 도구 경고", "app");

        assertThat(SqlDollarDetector.refOf(external, index.mappers())).isEmpty();
    }
}
