package io.layerscan.evidence;

import io.layerscan.detect.code.SqlDollarDetector;
import io.layerscan.index.ArgValue;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.CallSite;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.index.SourceIndex.TypeInfo;
import io.layerscan.index.SourceIndex.TypeKind;
import io.layerscan.model.Alert;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 테스트용 색인을 손으로 짜는 도우미. JavaParser 없이 수집기·규칙을 시험할 수 있게 한다.
 * Java 파일 경로는 FQCN에서 만든다 (demo.shop.ItemService → demo/shop/ItemService.java).
 */
final class FakeIndex {

    static final String MAPPER_XML = "mapper/ItemMapper.xml";

    private final List<TypeInfo> types = new ArrayList<>();
    private final List<MethodInfo> methods = new ArrayList<>();
    private final List<CallSite> calls = new ArrayList<>();
    private final List<MapperXmlIndex.DollarRef> refs = new ArrayList<>();

    FakeIndex type(String fqcn, TypeKind kind, String... annotations) {
        types.add(new TypeInfo(fqcn, kind, pathOf(fqcn), Set.of(annotations), Map.of(), List.of()));
        return this;
    }

    FakeIndex type(String fqcn, TypeKind kind, List<String> superTypes, String... annotations) {
        types.add(new TypeInfo(fqcn, kind, pathOf(fqcn), Set.of(annotations), Map.of(), superTypes));
        return this;
    }

    MethodInfo method(String owner, String name, Set<String> annotations, int startLine, int endLine,
                      ParamInfo... params) {
        MethodInfo method = new MethodInfo(owner, name, List.of(params), annotations, pathOf(owner),
                startLine, endLine);
        methods.add(method);
        return method;
    }

    /**
     * @param annotations "RequestParam" 또는 "Param=days"처럼 이름(=값)
     */
    static ParamInfo param(String name, String type, int line, String... annotations) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String annotation : annotations) {
            int eq = annotation.indexOf('=');
            if (eq < 0) {
                map.put(annotation, "");
            } else {
                map.put(annotation.substring(0, eq), annotation.substring(eq + 1));
            }
        }
        return new ParamInfo(name, type, map, line);
    }

    FakeIndex call(MethodInfo caller, MethodInfo target, int line, String text, ArgValue... args) {
        calls.add(new CallSite(caller, target, List.of(args), line, text));
        return this;
    }

    FakeIndex dollar(String namespace, String statementId, String name, int line) {
        refs.add(new MapperXmlIndex.DollarRef(MAPPER_XML, namespace, statementId, name, line));
        return this;
    }

    ProjectIndex build() {
        SourceIndex sources = new SourceIndex(types, methods, calls, new SourceIndex.Stats(0, 0, 0, 0));
        MapperXmlIndex mappers = new MapperXmlIndex(List.of(), refs, 1, List.of());
        Path root = Path.of("no-such-fake-root");
        return new ProjectIndex(root, sources, mappers, new ModuleLocator(root));
    }

    /** CODE-001 탐지기가 이 색인에서 낸 경고 중 그 줄의 것. */
    static Alert alertAt(ProjectIndex index, int line) {
        return new SqlDollarDetector().detect(index).stream()
                .filter(a -> a.location().display().endsWith(":" + line))
                .findFirst().orElseThrow();
    }

    static String pathOf(String fqcn) {
        return fqcn.replace('.', '/') + ".java";
    }
}
