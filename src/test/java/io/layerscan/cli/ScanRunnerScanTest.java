package io.layerscan.cli;

import io.layerscan.index.ArgValue;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.ProjectIndexer;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.index.SourceIndex.TypeInfo;
import io.layerscan.index.SourceIndex.TypeKind;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** scan 경로: 색인 → 탐지기 → 수집기 → 판단 → 출력. 색인은 손으로 짠 것을 주입한다. */
class ScanRunnerScanTest {

    private static final ScanInputs SRC = new ScanInputs(Path.of("src"), null, null, null, null);

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int scan(ProjectIndexer indexer, ScanInputs inputs) {
        return ScanRunner.standard(indexer).scan(inputs,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    /** 컨트롤러 @RequestParam days → Mapper ${days}가 한 번에 닿는 작은 프로젝트. */
    private static ProjectIndex requestToDollar(Path root) {
        MethodInfo mapper = new MethodInfo("demo.shop.ItemMapper", "recent",
                List.of(new ParamInfo("days", "java.lang.String", Map.of("Param", "days"), 9)),
                Set.of(), "app/src/main/java/demo/shop/ItemMapper.java", 9, 9);
        MethodInfo controller = new MethodInfo("demo.shop.ItemController", "recent",
                List.of(new ParamInfo("days", "java.lang.String", Map.of("RequestParam", "days"), 21)),
                Set.of("GetMapping"), "app/src/main/java/demo/shop/ItemController.java", 20, 24);
        SourceIndex sources = new SourceIndex(
                List.of(new TypeInfo("demo.shop.ItemMapper", TypeKind.INTERFACE, mapper.path(), Set.of("Mapper"),
                                Map.of(), List.of()),
                        new TypeInfo("demo.shop.ItemController", TypeKind.CLASS, controller.path(),
                                Set.of("Controller"), Map.of(), List.of())),
                List.of(mapper, controller),
                List.of(new SourceIndex.CallSite(controller, mapper,
                        List.of(new ArgValue.Param(0, "days", "days", 22)), 22, "itemMapper.recent(days)")),
                new SourceIndex.Stats(2, 0, 0, 3));
        MapperXmlIndex mappers = new MapperXmlIndex(List.of(),
                List.of(new MapperXmlIndex.DollarRef("app/src/main/resources/mapper/ItemMapper.xml",
                        "demo.shop.ItemMapper", "recent", "days", 6)), 1, List.of());
        return new ProjectIndex(root, sources, mappers, new ModuleLocator(root));
    }

    @Test
    void src를_색인해_경고를_찾고_근거와_함께_판정을_출력한다() {
        int code = scan(ScanRunnerScanTest::requestToDollar, SRC);

        String text = out.toString(StandardCharsets.UTF_8);
        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(text)
                .contains("색인: Java 2개 (파싱 실패 0) · Mapper XML 1개 · JSP 0개 · 필터 등록 0개 · 해석 못 한 호출 0 · 프로젝트 밖 호출 3")
                .contains("[CONFIRMED / MEDIUM] SQLI CWE-89  app/src/main/resources/mapper/ItemMapper.xml:6")
                .contains("① 입력 출처 | 위험 올림 | 강 | 파일 전체: 요청 파라미터 days가 가공 없이 ${days}에 도달")
                .contains("@ app/src/main/java/demo/shop/ItemController.java:21")
                .contains("→ app/src/main/java/demo/shop/ItemController.java:22  [1단계] ItemController.recent")
                .contains("⑤ 코드 소유 | 위험 올림 | 약 | 프로젝트 설정: 판단 대상인 자사 소스")
                .contains("소명 초안: 요청 파라미터 days가 가공 없이 ${days}에 도달")
                .contains("경고 1건 - CONFIRMED 1");
    }

    @Test
    void 경고가_없으면_종료코드_0() {
        Path root = Path.of("src");
        int code = scan(r -> new ProjectIndex(root, SourceIndex.empty(),
                new MapperXmlIndex(List.of(), List.of(), 0, List.of()), new ModuleLocator(root)), SRC);

        assertThat(code).isEqualTo(ScanRunner.EXIT_OK);
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("경고 0건");
    }

    @Test
    void src_폴더가_없거나_읽기_실패면_종료코드_2이고_1이_아니다() {
        int missing = scan(ScanRunnerScanTest::requestToDollar,
                new ScanInputs(Path.of("no-such-dir-for-test"), null, null, null, null));
        int failed = scan(root -> {
            throw new IOException("디스크 오류");
        }, SRC);

        assertThat(missing).isEqualTo(ScanRunner.EXIT_ERROR);
        assertThat(failed).isEqualTo(ScanRunner.EXIT_ERROR);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("--src 폴더가 없다").contains("디스크 오류");
    }

    @Test
    void src와_deploy가_모두_없거나_nginx만_있거나_경로가_없으면_색인하지_않고_종료코드_2() {
        ProjectIndexer never = root -> {
            throw new AssertionError("색인하면 안 된다");
        };
        Path legacy = Path.of("samples/vuln-groupware/deploy/legacy");

        int targetOnly = scan(never, new ScanInputs(null, null, null, "http://localhost:8080", null));
        int nginxOnly = scan(never, new ScanInputs(null, null, legacy.resolve("nginx.conf"), null, null));
        int noDeploy = scan(never, new ScanInputs(null, Path.of("no-such-deploy-dir"), null, null, null));
        int noNginx = scan(never, new ScanInputs(null, legacy, Path.of("no-such.conf"), null, null));

        assertThat(List.of(targetOnly, nginxOnly, noDeploy, noNginx)).containsOnly(ScanRunner.EXIT_ERROR);
        assertThat(err.toString(StandardCharsets.UTF_8))
                .contains("--src 또는 --deploy가 필요하다")
                .contains("--nginx는 --deploy와 함께 써야 한다")
                .contains("--deploy 폴더가 없다")
                .contains("--nginx 파일이 없다");
        assertThat(out.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    @Test
    void 입력이_없으면_색인하지_않고_종료코드_2() {
        int code = scan(root -> {
            throw new AssertionError("색인하면 안 된다");
        }, new ScanInputs(null, null, null, null, null));

        assertThat(code).isEqualTo(ScanRunner.EXIT_ERROR);
    }
}
