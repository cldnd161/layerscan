package io.layerscan.index;

import io.layerscan.index.SourceIndex.CallSite;
import io.layerscan.index.SourceIndex.MethodInfo;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** JavaParser로 픽스처 프로젝트를 실제로 읽는다 (JavaParser 필요). */
class JavaSourceIndexerTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/sqli-project");
    private static final String DIR = "shop/src/main/java/demo/shop/";

    private static SourceIndex index() throws IOException {
        return new JavaSourceIndexer().index(ROOT);
    }

    private static MethodInfo mapper(SourceIndex index, String id) {
        return index.mapperMethod("demo.shop.ItemMapper", id).orElseThrow();
    }

    @Test
    void 파싱에_실패한_파일은_건너뛰고_수만_센다() throws IOException {
        SourceIndex index = index();

        assertThat(index.stats().javaFiles()).isEqualTo(7);
        assertThat(index.stats().parseFailures()).isEqualTo(1);
        assertThat(index.type("demo.shop.Broken")).isEmpty();
        assertThat(index.type("demo.shop.ItemService")).isPresent();
    }

    @Test
    void methodAt이_메서드_경계를_맞힌다() throws IOException {
        SourceIndex index = index();

        assertThat(index.methodAt(DIR + "ItemService.java", 9)).map(MethodInfo::name).contains("search");
        assertThat(index.methodAt(DIR + "ItemService.java", 11)).map(MethodInfo::name).contains("search");
        assertThat(index.methodAt(DIR + "ItemService.java", 12)).isEmpty();
        assertThat(index.methodAt(DIR + "ItemService.java", 13)).map(MethodInfo::name).contains("sorted");
    }

    @Test
    void 필드_선언_타입으로_호출_대상을_해석한다() throws IOException {
        SourceIndex index = index();

        List<CallSite> callers = index.callersOf(mapper(index, "findByKeyword"));

        assertThat(callers).hasSize(1);
        assertThat(callers.get(0).caller().displayName()).isEqualTo("ItemService.search");
        assertThat(callers.get(0).line()).isEqualTo(10);
        assertThat(callers.get(0).args().get(0)).isEqualTo(new ArgValue.Param(0, "keyword", "keyword", 10));
    }

    @Test
    void 이름이_같고_인자_수가_다른_메서드로_잘못_연결하지_않는다() throws IOException {
        SourceIndex index = index();
        MethodInfo use = index.methodAt(DIR + "Printer.java", 12).orElseThrow();

        List<CallSite> calls = index.calls().stream().filter(c -> c.caller().equals(use)).toList();

        // print("a") → print(String), this.print("b", 2) → print(String, int), print() → 맞는 메서드가 없어 버림
        assertThat(calls).extracting(c -> c.target().params().size()).containsExactly(1, 2);
        assertThat(calls).extracting(CallSite::line).containsExactly(12, 13);
        assertThat(index.stats().unresolvedCalls()).isGreaterThanOrEqualTo(1);
    }

    @Test
    void 인자를_상수_enum_가공으로_분류한다() throws IOException {
        SourceIndex index = index();

        ArgValue constant = index.callersOf(mapper(index, "listFrom")).get(0).args().get(0);
        ArgValue sorted = index.callersOf(mapper(index, "listSorted")).get(0).args().get(0);
        ArgValue concat = index.callersOf(mapper(index, "findRecent")).get(0).args().get(0);

        assertThat(constant).isInstanceOf(ArgValue.Constant.class);
        assertThat(sorted).isInstanceOfSatisfying(ArgValue.LocalVar.class, local -> {
            assertThat(local.declaredType()).isEqualTo("java.lang.String");
            assertThat(local.assignments()).singleElement().isEqualTo(
                    new ArgValue.CallOnVar("kind", "demo.shop.SortKind", "column", "kind.column()", 15));
        });
        assertThat(concat).isInstanceOf(ArgValue.Other.class);
        assertThat(concat.text()).isEqualTo("\"1 \" + days");
    }

    @Test
    void 타입_종류와_어노테이션과_파라미터를_색인한다() throws IOException {
        SourceIndex index = index();

        assertThat(index.isProjectEnum("demo.shop.SortKind")).isTrue();
        assertThat(index.type("demo.shop.ItemMapper")).hasValueSatisfying(t -> {
            assertThat(t.kind()).isEqualTo(SourceIndex.TypeKind.INTERFACE);
            assertThat(t.annotations()).contains("Mapper");
        });
        assertThat(index.type("demo.shop.ItemController")).hasValueSatisfying(t -> {
            assertThat(t.annotations()).contains("Controller");
            assertThat(t.fieldTypes()).containsEntry("itemService", "demo.shop.ItemService");
        });
        MethodInfo search = index.methodAt(DIR + "ItemController.java", 15).orElseThrow();
        assertThat(search.annotations()).contains("GetMapping");
        assertThat(search.params().get(0).annotations()).containsEntry("RequestParam", "keyword");
        assertThat(search.params().get(0).line()).isEqualTo(14);
        assertThat(mapper(index, "findByKeyword").params().get(0).annotations()).containsEntry("Param", "keyword");
    }
}
