package io.layerscan.detect.deploy;

import io.layerscan.index.DeployIndex;
import io.layerscan.index.DeployIndex.DeployFile;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** DEP-001 위험 파일 탐지 (배포 색인을 손으로 짬). */
class DangerousArtifactDetectorTest {

    private static List<Alert> detect(String... relativePaths) {
        List<DeployFile> files = new ArrayList<>();
        for (String path : relativePaths) {
            files.add(new DeployFile(path, 10, "web/" + path));
        }
        DeployIndex deploy = new DeployIndex(Path.of("web").toAbsolutePath(), "web", files, null);
        return new DangerousArtifactDetector().detect(ProjectIndex.deployOnly(deploy));
    }

    @Test
    void 고위험_확장자와_물결표로_끝나는_파일을_잡는다() {
        List<Alert> alerts = detect("db/dump.sql", "conf/app.properties~", ".env", "logs/app.log");

        assertThat(alerts).extracting(a -> a.location().display())
                .containsExactly("web/db/dump.sql", "web/conf/app.properties~", "web/.env", "web/logs/app.log");
        assertThat(alerts).extracting(Alert::message).containsExactly(
                "고위험 파일(.sql), 파일명에 dump", "편집기 백업 파일(끝이 ~)", "고위험 파일(.env)", "고위험 파일(.log)");
        Alert first = alerts.get(0);
        assertThat(first.id()).isEqualTo("DEP-001:web/db/dump.sql");
        assertThat(first.source()).isEqualTo("builtin:DEP-001");
        assertThat(first.category()).isEqualTo(Category.ARTIFACT);
        assertThat(first.cwe()).isEqualTo("CWE-530");
        assertThat(first.location()).isEqualTo(FileLocation.of("web/db/dump.sql"));
        assertThat(first.module()).isNull();
    }

    @Test
    void 압축_파일은_긴_확장자부터_한_번만_잡고_파일명_패턴을_메시지에_적는다() {
        List<Alert> alerts = detect("static/backup_20240115.zip", "static/site.tar.gz", "static/js/app.js.gz");

        assertThat(alerts).hasSize(3);
        assertThat(alerts).extracting(Alert::message).containsExactly(
                "압축 파일(.zip), 파일명에 backup·날짜 패턴 20240115",
                "압축 파일(.tar.gz)",
                "압축 파일(.gz)");
    }

    @Test
    void 위험_확장자가_아닌_파일과_비슷한_이름은_잡지_않는다() {
        List<Alert> alerts = detect("static/js/app.js", "index.html", "nginx.conf", "static/data.gzip",
                "static/zipcode.js", "backup/readme.txt");

        assertThat(alerts).isEmpty();
    }

    @Test
    void 배포_폴더가_없으면_경고가_없다() {
        Path root = Path.of("no-such-fake-root");
        ProjectIndex index = new ProjectIndex(root, io.layerscan.index.SourceIndex.empty(),
                new MapperXmlIndex(List.of(), List.of(), 0, List.of()), new ModuleLocator(root));

        assertThat(new DangerousArtifactDetector().detect(index)).isEmpty();
    }

    @Test
    void 파일명_패턴은_단어_시작에서만_본다() {
        ArtifactKind zip = ArtifactKind.classify("x.zip").orElseThrow();

        assertThat(zip.nameHints("db-2024_01.zip")).containsExactly("db", "날짜 패턴 2024_01");
        assertThat(zip.nameHints("site_bak.zip")).containsExactly("bak");
        assertThat(zip.nameHints("feedback.zip")).isEmpty();
        assertThat(zip.nameHints("mydb.zip")).isEmpty();
        assertThat(zip.nameHints("release-123456789.zip")).isEmpty();  // 9자리 숫자는 날짜 아님
        assertThat(ArtifactKind.classify("a.TAR.GZ")).map(ArtifactKind::extension).contains(".tar.gz");
        assertThat(ArtifactKind.classify("a.gzip")).isEmpty();
    }
}
