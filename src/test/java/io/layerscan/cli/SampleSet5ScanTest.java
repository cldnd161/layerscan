package io.layerscan.cli;

import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.ProjectIndexer;
import io.layerscan.index.SourceIndex;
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

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 세트 5 DEP-001 (P3): 실제 배포 폴더·nginx.conf로 scan을 돌린다 (JDK만).
 * 소스 색인(JavaParser)은 비워 두므로 기존 7건은 나오지 않는다. 7건 + DEP는 실제 색인을 쓰는 SampleScanIntegrationTest가 본다.
 */
class SampleSet5ScanTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final Path LEGACY = ROOT.resolve("deploy/legacy");
    private static final Path HARDENED = ROOT.resolve("deploy/hardened");
    private static final String LEGACY_ZIP = "deploy/legacy/static/backup_20240115.zip";
    private static final String HARDENED_ZIP = "deploy/hardened/static/backup_20240115.zip";
    private static final String HARDENED_GZ = "deploy/hardened/static/js/app.js.gz";

    /** 소스 색인 없이 src 루트만 있는 색인기 (JavaParser 대신). */
    private static final ProjectIndexer NO_SOURCES = root -> new ProjectIndex(root, SourceIndex.empty(),
            new MapperXmlIndex(List.of(), List.of(), 0, List.of()), new ModuleLocator(root));

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int scan(Path deploy, Path nginx) {
        return ScanRunner.standard(NO_SOURCES).scan(new ScanInputs(ROOT, deploy, nginx, null, null),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private static List<Judgment> judge(Path deploy, Path nginx) throws Exception {
        io.layerscan.index.DeployIndex index = io.layerscan.index.DeployIndex.scan(deploy, ROOT);
        if (nginx != null) {
            index = index.withNginx(io.layerscan.index.NginxConfParser.parse(nginx,
                    io.layerscan.index.DeployIndex.displayPath(nginx, ROOT)));
        }
        ProjectIndex project = NO_SOURCES.index(ROOT).withDeploy(index);
        return ScanRunner.standard(NO_SOURCES).judge(project);
    }

    private static Judgment at(List<Judgment> judgments, String path) {
        return judgments.stream().filter(j -> j.alert().location().equals(FileLocation.of(path)))
                .findFirst().orElseThrow();
    }

    private static Evidence axis(Judgment judgment, Axis axis) {
        return judgment.evidences().stream().filter(e -> e.axis() == axis).findFirst().orElseThrow();
    }

    @Test
    void legacy_백업_zip은_CONFIRMED_MEDIUM이고_old_lib_js_app_js_nginx_conf에는_경고가_없다() throws Exception {
        List<Judgment> judgments = judge(LEGACY, LEGACY.resolve("nginx.conf"));

        assertThat(judgments).extracting(j -> j.alert().location().display()).containsExactly(LEGACY_ZIP);
        Judgment zip = judgments.get(0);
        assertThat(zip.alert().category()).isEqualTo(Category.ARTIFACT);
        assertThat(zip.alert().message()).isEqualTo("압축 파일(.zip), 파일명에 backup·날짜 패턴 20240115");
        assertThat(axis(zip, Axis.OWNERSHIP).effect()).isEqualTo(Effect.RAISES);
        assertThat(axis(zip, Axis.OWNERSHIP).strength()).isEqualTo(Strength.STRONG);
        Evidence control = axis(zip, Axis.CONTROL);
        assertThat(control.effect()).isEqualTo(Effect.RAISES);
        assertThat(control.strength()).isEqualTo(Strength.STRONG);
        assertThat(control.summary())
                .isEqualTo("nginx가 정적 파일로 그대로 서빙 (location /static/ { root /usr/share/nginx/html; })");
        assertThat(control.location()).isEqualTo(new FileLocation("deploy/legacy/nginx.conf", 16));
        assertThat(zip.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(zip.confidence()).isEqualTo(Confidence.MEDIUM);
        // 코드용 ⑤("src/main/")는 붙지 않는다: ⑤ 하나, ⑥ 하나
        assertThat(zip.evidences()).hasSize(2);
    }

    @Test
    void hardened_zip은_CONTROLLED_ELSEWHERE_MEDIUM이고_app_js_gz는_LIKELY_FALSE_POSITIVE_HIGH() throws Exception {
        List<Judgment> judgments = judge(HARDENED, HARDENED.resolve("nginx.conf"));

        assertThat(judgments).extracting(j -> j.alert().location().display())
                .containsExactly(HARDENED_ZIP, HARDENED_GZ);

        Judgment zip = at(judgments, HARDENED_ZIP);
        Evidence control = axis(zip, Axis.CONTROL);
        assertThat(control.effect()).isEqualTo(Effect.LOWERS);
        assertThat(control.strength()).isEqualTo(Strength.STRONG);
        assertThat(control.summary())
                .isEqualTo("nginx가 접근 차단 (location ~* \\.(zip|bak|sql|old|orig)$ { deny all; })");
        assertThat(zip.disposition()).isEqualTo(Disposition.CONTROLLED_ELSEWHERE);
        assertThat(zip.confidence()).isEqualTo(Confidence.MEDIUM);

        Judgment gz = at(judgments, HARDENED_GZ);
        assertThat(axis(gz, Axis.OWNERSHIP).summary())
                .isEqualTo("원본 app.js 옆의 사전 압축본 (nginx gzip_static on)");
        assertThat(axis(gz, Axis.CONTROL).effect()).isEqualTo(Effect.RAISES);    // /static/로 서빙되지만
        assertThat(gz.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(gz.confidence()).isEqualTo(Confidence.HIGH);
    }

    @Test
    void scan_출력과_종료_코드() {
        int code = scan(HARDENED, HARDENED.resolve("nginx.conf"));

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_OK);   // CONFIRMED 없음 (소스 색인 비움)
        assertThat(text)
                .contains("배포: 파일 4개 (deploy/hardened) · nginx deploy/hardened/nginx.conf (server 1개, location 3개)")
                .contains("[CONTROLLED_ELSEWHERE / MEDIUM] ARTIFACT CWE-530  " + HARDENED_ZIP + "\n")
                .contains("  경고: DEP-001 (builtin:DEP-001) 압축 파일(.zip), 파일명에 backup·날짜 패턴 20240115")
                .contains("[LIKELY_FALSE_POSITIVE / HIGH] ARTIFACT CWE-530  " + HARDENED_GZ + "\n")
                .endsWith("경고 2건 - LIKELY_FALSE_POSITIVE 1, CONTROLLED_ELSEWHERE 1\n")
                .doesNotContain("\r");
    }

    @Test
    void 근거_위치는_콘솔_근거_줄에_한_번만_나오고_소명_초안에는_남는다() {
        int code = scan(HARDENED, HARDENED.resolve("nginx.conf"));

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_OK);
        // 12/3 위치 정리 전에는 근거 요약 안에 "@ nginx.conf:17"이 한 번 더 있었다
        assertThat(text).doesNotContain("@ nginx.conf:").doesNotContain("(nginx.conf:");
        assertThat(text).contains("    - ⑥ 통제 위치 | 위험 내림 | 강 | 배포 환경: nginx가 접근 차단 "
                + "(location ~* \\.(zip|bak|sql|old|orig)$ { deny all; })  @ deploy/hardened/nginx.conf:17\n");
        assertThat(text).contains("  소명 초안: nginx가 접근 차단 (location ~* \\.(zip|bak|sql|old|orig)$ { deny all; }) "
                + "(deploy/hardened/nginx.conf:17). 파일은 남아 있으나");
        // gz: gzip_static 위치는 trace 한 줄과 소명 초안에
        assertThat(text).contains("    - ⑤ 코드 소유 | 위험 내림 | 강 | 배포 환경: 원본 app.js 옆의 사전 압축본 (nginx gzip_static on)\n"
                + "        → deploy/hardened/nginx.conf:11  gzip_static on;\n");
        assertThat(text).contains("  소명 초안: 원본 app.js 옆의 사전 압축본 (nginx gzip_static on) "
                + "(deploy/hardened/nginx.conf:11). 빌드 산출물로 보인다.");
        assertThat(count(text, "deploy/hardened/nginx.conf:17")).isEqualTo(2);   // 근거 줄 1 + 소명 1
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + 1)) {
            n++;
        }
        return n;
    }

    @Test
    void deploy가_없으면_DEP_경고는_0건이고_색인_요약도_그대로다() {
        int code = scan(null, null);

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_OK);
        assertThat(text).doesNotContain("배포:").doesNotContain("ARTIFACT");
        assertThat(text.lines().toList()).first().asString().startsWith("색인: Java 0개");
        assertThat(text.lines().toList().get(1)).isEmpty();
    }

    @Test
    void nginx_없이_deploy만_주면_6축은_UNKNOWN이라_NEEDS_REVIEW() throws Exception {
        Judgment zip = judge(LEGACY, null).get(0);

        assertThat(axis(zip, Axis.CONTROL).summary()).isEqualTo("웹서버 설정이 주어지지 않음");
        assertThat(zip.disposition()).isEqualTo(Disposition.NEEDS_REVIEW);
        assertThat(zip.confidence()).isEqualTo(Confidence.LOW);
    }

    @Test
    void src_없이_deploy만_주면_폴더_이름을_앞에_붙여_표시한다() {
        int code = ScanRunner.standard(root -> {
            throw new AssertionError("소스 색인을 하면 안 된다");
        }).scan(new ScanInputs(null, LEGACY, LEGACY.resolve("nginx.conf"), null, null),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(text).doesNotContain("색인: Java")
                .contains("배포: 파일 4개 (legacy) · nginx legacy/nginx.conf (server 1개, location 2개)")
                .contains("[CONFIRMED / MEDIUM] ARTIFACT CWE-530  legacy/static/backup_20240115.zip\n")
                .contains("@ legacy/nginx.conf:16");
    }
}
