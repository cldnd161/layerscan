package io.layerscan.index;

import io.layerscan.index.SourceIndex.CallSite;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.TypeInfo;
import io.layerscan.index.SourceIndex.TypeKind;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** 색인 조회 API (JDK만). 실제 소스 파싱은 JavaSourceIndexerTest에서 본다. */
class SourceIndexTest {

    private static final String PATH = "demo/shop/ItemService.java";

    private static MethodInfo method(String owner, String name, int start, int end) {
        return new MethodInfo(owner, name, List.of(), Set.of(), owner.replace('.', '/') + ".java", start, end);
    }

    private static TypeInfo type(String fqcn, TypeKind kind, String... superTypes) {
        return new TypeInfo(fqcn, kind, fqcn.replace('.', '/') + ".java", Set.of(), Map.of(), List.of(superTypes));
    }

    @Test
    void methodAt은_메서드_경계_안의_줄만_맞힌다() {
        MethodInfo first = method("demo.shop.ItemService", "first", 10, 14);
        MethodInfo second = method("demo.shop.ItemService", "second", 16, 20);
        SourceIndex index = new SourceIndex(List.of(), List.of(first, second), List.of(),
                new SourceIndex.Stats(1, 0, 0, 0));

        assertThat(index.methodAt(PATH, 10)).contains(first);
        assertThat(index.methodAt(PATH, 14)).contains(first);
        assertThat(index.methodAt(PATH, 16)).contains(second);
        assertThat(index.methodAt(PATH, 15)).isEmpty();
        assertThat(index.methodAt("other/File.java", 12)).isEmpty();
    }

    @Test
    void methodAt은_겹치면_가장_좁은_범위를_고른다() {
        MethodInfo outer = method("demo.shop.ItemService", "outer", 10, 30);
        MethodInfo inner = method("demo.shop.ItemService", "inner", 15, 18);
        SourceIndex index = new SourceIndex(List.of(), List.of(outer, inner), List.of(),
                new SourceIndex.Stats(1, 0, 0, 0));

        assertThat(index.methodAt(PATH, 16)).contains(inner);
        assertThat(index.methodAt(PATH, 25)).contains(outer);
    }

    @Test
    void callersOf는_인터페이스를_거친_호출도_찾는다() {
        MethodInfo api = method("demo.shop.ItemService", "search", 5, 5);
        MethodInfo impl = method("demo.shop.ItemServiceImpl", "search", 10, 12);
        MethodInfo controller = method("demo.shop.ItemController", "list", 20, 25);
        CallSite viaInterface = new CallSite(controller, api, List.of(), 22, "itemService.search()");
        SourceIndex index = new SourceIndex(
                List.of(type("demo.shop.ItemService", TypeKind.INTERFACE),
                        type("demo.shop.ItemServiceImpl", TypeKind.CLASS, "demo.shop.ItemService")),
                List.of(api, impl, controller), List.of(viaInterface), new SourceIndex.Stats(3, 0, 0, 0));

        assertThat(index.callersOf(impl)).containsExactly(viaInterface);
        assertThat(index.callersOf(api)).containsExactly(viaInterface);
    }

    @Test
    void callersOf는_이름이_같아도_다른_타입의_메서드_호출을_섞지_않는다() {
        MethodInfo itemSearch = method("demo.shop.ItemService", "search", 5, 7);
        MethodInfo orderSearch = method("demo.shop.OrderService", "search", 5, 7);
        MethodInfo controller = method("demo.shop.ItemController", "list", 20, 25);
        CallSite toOrder = new CallSite(controller, orderSearch, List.of(), 22, "orderService.search()");
        SourceIndex index = new SourceIndex(
                List.of(type("demo.shop.ItemService", TypeKind.CLASS), type("demo.shop.OrderService", TypeKind.CLASS)),
                List.of(itemSearch, orderSearch, controller), List.of(toOrder), new SourceIndex.Stats(3, 0, 0, 0));

        assertThat(index.callersOf(itemSearch)).isEmpty();
    }

    @Test
    void mapperMethod와_isProjectEnum() {
        MethodInfo find = method("demo.shop.ItemMapper", "findByName", 8, 8);
        SourceIndex index = new SourceIndex(
                List.of(type("demo.shop.ItemMapper", TypeKind.INTERFACE), type("demo.shop.SortKind", TypeKind.ENUM)),
                List.of(find), List.of(), new SourceIndex.Stats(2, 0, 0, 0));

        assertThat(index.mapperMethod("demo.shop.ItemMapper", "findByName")).contains(find);
        assertThat(index.mapperMethod("demo.shop.ItemMapper", "nothing")).isEmpty();
        assertThat(index.isProjectEnum("demo.shop.SortKind")).isTrue();
        assertThat(index.isProjectEnum("demo.shop.ItemMapper")).isFalse();
        assertThat(index.isProjectEnum("java.time.DayOfWeek")).isFalse();
    }
}
