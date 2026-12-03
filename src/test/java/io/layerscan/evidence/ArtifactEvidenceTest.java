package io.layerscan.evidence;

import io.layerscan.detect.deploy.DangerousArtifactDetector;
import io.layerscan.index.DeployIndex;
import io.layerscan.index.DeployIndex.DeployFile;
import io.layerscan.index.NginxConfParser;
import io.layerscan.index.NginxConfig;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** 배포 파일의 ⑤ 코드 소유(ArtifactOwnershipCollector)·⑥ 통제 위치(ServingControlCollector). 색인은 손으로 짠다. */
class ArtifactEvidenceTest {

    private static final String CONF = "web/nginx.conf";

    private static ProjectIndex index(String nginx, String... relativePaths) {
        List<DeployFile> files = new ArrayList<>();
        for (String path : relativePaths) {
            files.add(new DeployFile(path, 10, "web/" + path));
        }
        NginxConfig config = nginx == null ? null : NginxConfParser.parseText(nginx, CONF);
        return ProjectIndex.deployOnly(new DeployIndex(Path.of("web").toAbsolutePath(), "web", files, config));
    }

    private static Alert alert(ProjectIndex index, String relativePath) {
        return new DangerousArtifactDetector().detect(index).stream()
                .filter(a -> a.location().equals(FileLocation.of("web/" + relativePath))).findFirst().orElseThrow();
    }

    private static Evidence ownership(ProjectIndex index, String relativePath) {
        List<Evidence> evidences = new ArtifactOwnershipCollector().collect(alert(index, relativePath), index);
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.OWNERSHIP);
        assertThat(evidences.get(0).scope()).isEqualTo(ContextScope.DEPLOY);
        return evidences.get(0);
    }

    private static Evidence control(String nginx, String relativePath) {
        ProjectIndex index = index(nginx, relativePath);
        List<Evidence> evidences = new ServingControlCollector().collect(alert(index, relativePath), index);
        assertThat(evidences).hasSize(1);
        assertThat(evidences.get(0).axis()).isEqualTo(Axis.CONTROL);
        assertThat(evidences.get(0).scope()).isEqualTo(ContextScope.DEPLOY);
        return evidences.get(0);
    }

    private static String server(String locations) {
        return "http {\n  server {\n" + locations + "\n  }\n}\n";
    }

    // ------------------------------------------------------------ ⑤

    @Test
    void 원본_옆의_gz는_LOWERS_STRONG이고_gzip_static이면_문구에_덧붙인다() {
        ProjectIndex plain = index(null, "js/app.js", "js/app.js.gz");
        ProjectIndex withNginx = index("http {\n gzip_static on;\n server { location / { root /srv; } }\n}",
                "js/app.js", "js/app.js.gz");

        Evidence e = ownership(plain, "js/app.js.gz");
        assertThat(e.effect()).isEqualTo(Effect.LOWERS);
        assertThat(e.strength()).isEqualTo(Strength.STRONG);
        assertThat(e.summary()).isEqualTo("원본 app.js 옆의 사전 압축본");
        assertThat(ownership(withNginx, "js/app.js.gz").summary())
                .isEqualTo("원본 app.js 옆의 사전 압축본 (nginx gzip_static on)");
        assertThat(ownership(withNginx, "js/app.js.gz").trace()).extracting(t -> t.location().display(), t -> t.note())
                .containsExactly(org.assertj.core.api.Assertions.tuple("web/nginx.conf:2", "gzip_static on;"));
        assertThat(e.trace()).isEmpty();
    }

    @Test
    void 원본이_없는_gz와_원본이_다시_위험_파일인_gz는_LOWERS가_아니다() {
        ProjectIndex index = index(null, "js/app.js.gz", "db/dump.sql", "db/dump.sql.gz");

        Evidence alone = ownership(index, "js/app.js.gz");
        assertThat(alone.effect()).isEqualTo(Effect.RAISES);
        assertThat(alone.strength()).isEqualTo(Strength.WEAK);
        assertThat(alone.summary()).isEqualTo("용도를 알 수 없는 압축 파일");
        assertThat(ownership(index, "db/dump.sql.gz").effect()).isEqualTo(Effect.RAISES);
    }

    @Test
    void 날짜_패턴_압축_파일과_고위험_확장자는_RAISES_STRONG() {
        ProjectIndex index = index(null, "static/backup_20240115.zip", "db/schema.sql");

        Evidence zip = ownership(index, "static/backup_20240115.zip");
        assertThat(zip.effect()).isEqualTo(Effect.RAISES);
        assertThat(zip.strength()).isEqualTo(Strength.STRONG);
        assertThat(zip.summary()).isEqualTo("백업·덤프 성격의 파일 (파일명에 backup·날짜 패턴 20240115)");
        assertThat(ownership(index, "db/schema.sql").summary()).isEqualTo("백업·덤프 성격의 파일 (고위험 파일(.sql))");
    }

    @Test
    void 패턴_없는_압축_파일은_RAISES_WEAK() {
        Evidence e = ownership(index(null, "static/assets.zip"), "static/assets.zip");

        assertThat(e.effect()).isEqualTo(Effect.RAISES);
        assertThat(e.strength()).isEqualTo(Strength.WEAK);
    }

    @Test
    void 코드용_5축_수집기는_배포_파일_경고에_근거를_내지_않고_배포_수집기는_코드_경고에_내지_않는다() {
        ProjectIndex index = index(null, "static/assets.zip");
        Alert code = new Alert("CODE-001:x", "builtin:CODE-001", Category.SQLI, "CWE-89",
                new FileLocation("app/src/main/resources/x.xml", 3), "m", null);

        assertThat(new OwnershipCollector().collect(alert(index, "static/assets.zip"), index)).isEmpty();
        assertThat(new ArtifactOwnershipCollector().collect(code, index)).isEmpty();
        assertThat(new ServingControlCollector().collect(code, index)).isEmpty();
    }

    // ------------------------------------------------------------ ⑥

    @Test
    void deny_all_return_404_internal이면_LOWERS_STRONG() {
        Evidence deny = control(server("    location ~* \\.(zip|bak)$ {\n      deny all;\n    }\n"
                + "    location /static/ { root /srv; }"), "static/a.zip");
        Evidence ret = control(server("    location /static/ { return 404; }"), "static/a.zip");
        Evidence internal = control(server("    location /static/ { internal; root /srv; }"), "static/a.zip");

        assertThat(deny.effect()).isEqualTo(Effect.LOWERS);
        assertThat(deny.strength()).isEqualTo(Strength.STRONG);
        // 위치는 요약이 아니라 근거 위치에만 (12/3)
        assertThat(deny.summary()).isEqualTo("nginx가 접근 차단 (location ~* \\.(zip|bak)$ { deny all; })");
        assertThat(deny.location()).isEqualTo(new FileLocation(CONF, 3));
        assertThat(deny.trace()).isEmpty();
        assertThat(ret.effect()).isEqualTo(Effect.LOWERS);
        assertThat(ret.summary()).contains("{ return 404; }");
        assertThat(internal.effect()).isEqualTo(Effect.LOWERS);
        assertThat(internal.summary()).contains("{ internal; }");
    }

    @Test
    void root로_서빙하고_차단이_없으면_RAISES_STRONG_상속된_root도_같다() {
        Evidence own = control(server("    location /static/ { root /usr/share/nginx/html; }"), "static/a.zip");
        Evidence inherited = control("http {\n  server {\n    root /srv;\n    location /static/ { }\n  }\n}",
                "static/a.zip");

        assertThat(own.effect()).isEqualTo(Effect.RAISES);
        assertThat(own.strength()).isEqualTo(Strength.STRONG);
        assertThat(own.summary())
                .isEqualTo("nginx가 정적 파일로 그대로 서빙 (location /static/ { root /usr/share/nginx/html; })");
        assertThat(inherited.effect()).isEqualTo(Effect.RAISES);
        assertThat(inherited.summary())
                .isEqualTo("nginx가 정적 파일로 그대로 서빙 (location /static/ { } - root /srv;는 상위 블록에서 상속)");
        // 상속한 root의 위치는 trace에
        assertThat(inherited.location()).isEqualTo(new FileLocation(CONF, 4));
        assertThat(inherited.trace()).extracting(t -> t.location().display(), t -> t.note())
                .containsExactly(org.assertj.core.api.Assertions.tuple(CONF + ":3", "root /srv; (상속)"));
    }

    @Test
    void 상위_블록의_deny_all도_차단이고_allow_all이_먼저면_차단이_아니다() {
        Evidence serverDeny = control("http {\n  server {\n    deny all;\n    location /static/ { root /srv; }\n  }\n}",
                "static/a.zip");
        Evidence allowFirst = control(server("    location /static/ { allow all; deny all; root /srv; }"),
                "static/a.zip");

        assertThat(serverDeny.effect()).isEqualTo(Effect.LOWERS);
        assertThat(allowFirst.effect()).isEqualTo(Effect.RAISES);
    }

    @Test
    void proxy_pass_alias_맞는_location_없음_설정_없음은_UNKNOWN_WEAK() {
        Evidence proxy = control(server("    location / { proxy_pass http://app:8080/; }"), "static/a.zip");
        Evidence alias = control(server("    location /static/ { alias /data/; }"), "static/a.zip");
        Evidence none = control(server("    location /api/ { root /srv; }"), "static/a.zip");
        Evidence redirect = control(server("    location /static/ { return 301 /x; }"), "static/a.zip");
        Evidence nested = control(server("    location /static/ { location /static/js/ { } root /srv; }"),
                "static/a.zip");
        Evidence noConfig = control(null, "static/a.zip");

        for (Evidence e : List.of(proxy, alias, none, redirect, nested, noConfig)) {
            assertThat(e.effect()).isEqualTo(Effect.UNKNOWN);
            assertThat(e.strength()).isEqualTo(Strength.WEAK);
        }
        assertThat(proxy.summary()).startsWith("proxy_pass(location /");
        assertThat(alias.summary()).startsWith("alias(");
        assertThat(none.summary()).isEqualTo("요청 URL /static/a.zip에 맞는 location이 없어 서빙 여부를 정적으로 알 수 없음");
        assertThat(noConfig.summary()).isEqualTo("웹서버 설정이 주어지지 않음");
    }

    @Test
    void 정규식_판단_불가와_읽지_못한_설정은_UNKNOWN() {
        Evidence badRegex = control(server("    location ~ [z-a] { }\n    location /static/ { root /srv; }"),
                "static/a.zip");
        Evidence broken = control("http { server { listen 80 }", "static/a.zip");

        assertThat(badRegex.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(badRegex.summary()).startsWith("location ~ [z-a]의 정규식을 해석하지 못해");
        assertThat(broken.effect()).isEqualTo(Effect.UNKNOWN);
        assertThat(broken.summary()).startsWith("nginx 설정을 읽지 못해");
    }

    @Test
    void server가_2개거나_mime_types_외_include가_있으면_WEAK로_낮춘다() {
        Evidence twoServers = control("http {\n  server { location ~ \\.zip$ { deny all; } }\n"
                + "  server { location / { root /srv; } }\n}", "static/a.zip");
        Evidence include = control("http {\n  include /etc/nginx/mime.types;\n  include conf.d/*.conf;\n"
                + "  server { location /static/ { root /srv; } }\n}", "static/a.zip");

        assertThat(twoServers.effect()).isEqualTo(Effect.LOWERS);
        assertThat(twoServers.strength()).isEqualTo(Strength.WEAK);
        assertThat(twoServers.summary()).endsWith(" - server 블록 2개 중 첫 번째만 봄");
        assertThat(include.effect()).isEqualTo(Effect.RAISES);
        assertThat(include.strength()).isEqualTo(Strength.WEAK);
        assertThat(include.summary()).endsWith(" - include conf.d/*.conf를 읽지 않음");
        assertThat(include.trace()).extracting(t -> t.location().display())
                .containsExactly(CONF + ":3");
    }
}
