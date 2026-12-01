package io.layerscan.index;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Java 소스 색인 (타입·메서드·호출 지점). 이 클래스는 JDK만 쓴다.
 * 소스를 읽어 채우는 일은 {@link JavaSourceIndexer}(JavaParser)가 맡는다.
 *
 * <p>모든 경로는 --src 기준 상대 경로('/')다. 타입 이름은 해석했으면 FQCN, 못 했으면 원래 이름 그대로다.</p>
 */
public final class SourceIndex {

    public enum TypeKind { CLASS, INTERFACE, ENUM, RECORD, ANNOTATION }

    /**
     * @param annotations 어노테이션 단순 이름 (예: "Controller", "Mapper")
     * @param fieldTypes  필드 이름 → 선언 타입
     * @param superTypes  extends·implements 타입
     */
    public record TypeInfo(String fqcn, TypeKind kind, String path, Set<String> annotations,
                           Map<String, String> fieldTypes, List<String> superTypes) {
        public TypeInfo {
            annotations = Set.copyOf(annotations);
            fieldTypes = Map.copyOf(fieldTypes);
            superTypes = List.copyOf(superTypes);
        }

        public String simpleName() {
            return fqcn.substring(fqcn.lastIndexOf('.') + 1);
        }
    }

    /**
     * @param annotations 어노테이션 단순 이름 → 값 (예: Param → "days"). 값이 없으면 빈 문자열.
     * @param line        파라미터 선언이 시작하는 줄 (어노테이션 포함)
     */
    public record ParamInfo(String name, String type, Map<String, String> annotations, int line) {
        public ParamInfo {
            annotations = Map.copyOf(annotations);
        }

        public boolean hasAnnotation(String simpleName) {
            return annotations.containsKey(simpleName);
        }
    }

    public record MethodInfo(String ownerFqcn, String name, List<ParamInfo> params, Set<String> annotations,
                             String path, int startLine, int endLine) {
        public MethodInfo {
            params = List.copyOf(params);
            annotations = Set.copyOf(annotations);
        }

        /** 예: "BoardService.searchBoard" */
        public String displayName() {
            return ownerFqcn.substring(ownerFqcn.lastIndexOf('.') + 1) + "." + name;
        }
    }

    /**
     * @param caller 호출한 메서드
     * @param target 호출 대상 메서드
     * @param args   인자마다 미리 분류한 값
     * @param text   호출식 원문
     */
    public record CallSite(MethodInfo caller, MethodInfo target, List<ArgValue> args, int line, String text) {
        public CallSite {
            args = List.copyOf(args);
        }
    }

    /**
     * @param unresolvedCalls 받는 쪽 타입이나 대상 메서드를 찾지 못해 버린 호출 수
     * @param externalCalls   받는 쪽 타입이 프로젝트 밖(JDK·라이브러리)이라 버린 호출 수
     */
    public record Stats(int javaFiles, int parseFailures, int unresolvedCalls, int externalCalls) {
    }

    /**
     * 핸들러 메서드의 return 문 하나.
     *
     * @param params       식 안에 이름이 나오는 그 메서드의 파라미터 (가공된 것 포함, 예: {@code name.trim()}의 name)
     * @param directParams 가공 없이 나오는 파라미터: 식 전체이거나 {@code +} 연결의 항
     */
    public record ReturnPoint(int line, String text, List<String> params, List<String> directParams) {
        public ReturnPoint {
            params = List.copyOf(params);
            directParams = List.copyOf(directParams);
        }
    }

    /**
     * 컨트롤러 핸들러 메서드 (클래스 @Controller·@RestController + 메서드 @RequestMapping·@GetMapping 등).
     *
     * @param requestPath  클래스 + 메서드 매핑의 문자열 리터럴을 이은 요청 경로 (예: "/board/preview"). 리터럴이 아니면 null.
     * @param responseBody 메서드 @ResponseBody 또는 클래스 @RestController·@ResponseBody
     * @param produces     produces 값 (리터럴만, 여러 개면 ", "로 이음). 없거나 리터럴이 아니면 null.
     * @param returnType   반환 타입 원문 (예: "String", "NoticeVO")
     */
    public record HandlerInfo(MethodInfo method, String requestPath, boolean responseBody, String produces,
                              String returnType, List<ReturnPoint> returns) {
        public HandlerInfo {
            returns = List.copyOf(returns);
        }
    }

    private final Map<String, TypeInfo> types;
    private final List<MethodInfo> methods;
    private final List<CallSite> calls;
    private final List<HandlerInfo> handlers;
    private final Stats stats;

    public SourceIndex(List<TypeInfo> types, List<MethodInfo> methods, List<CallSite> calls, Stats stats) {
        this(types, methods, calls, List.of(), stats);
    }

    public SourceIndex(List<TypeInfo> types, List<MethodInfo> methods, List<CallSite> calls,
                       List<HandlerInfo> handlers, Stats stats) {
        Map<String, TypeInfo> byName = new LinkedHashMap<>();
        for (TypeInfo type : types) {
            byName.put(type.fqcn(), type);
        }
        this.types = Map.copyOf(byName);
        this.methods = List.copyOf(methods);
        this.calls = List.copyOf(calls);
        this.handlers = List.copyOf(handlers);
        this.stats = stats;
    }

    /** 컨트롤러 핸들러 메서드 목록. */
    public List<HandlerInfo> handlers() {
        return handlers;
    }

    public static SourceIndex empty() {
        return new SourceIndex(List.of(), List.of(), List.of(), new Stats(0, 0, 0, 0));
    }

    public Optional<TypeInfo> type(String fqcn) {
        return Optional.ofNullable(types.get(fqcn));
    }

    public List<MethodInfo> methods() {
        return methods;
    }

    public List<CallSite> calls() {
        return calls;
    }

    public Stats stats() {
        return stats;
    }

    /** 그 줄을 포함하는 메서드. 겹치면(익명 클래스 등) 범위가 가장 좁은 것. */
    public Optional<MethodInfo> methodAt(String path, int line) {
        return methods.stream()
                .filter(m -> m.path().equals(path) && m.startLine() <= line && line <= m.endLine())
                .min(Comparator.comparingInt(m -> m.endLine() - m.startLine()));
    }

    /**
     * 그 메서드를 부르는 호출 지점.
     * 인터페이스를 거쳐 부르는 경우(Service 인터페이스 + Impl)도 찾도록, 소속 타입의 상위 타입에 있는
     * 같은 이름·같은 파라미터 수의 메서드를 대상으로 한 호출도 포함한다.
     */
    public List<CallSite> callersOf(MethodInfo method) {
        Set<String> owners = new HashSet<>();
        owners.add(method.ownerFqcn());
        owners.addAll(allSuperTypes(method.ownerFqcn()));
        List<CallSite> result = new ArrayList<>();
        for (CallSite call : calls) {
            MethodInfo target = call.target();
            boolean same = target.equals(method);
            boolean viaSuper = !same && owners.contains(target.ownerFqcn())
                    && target.name().equals(method.name())
                    && target.params().size() == method.params().size();
            if (same || viaSuper) {
                result.add(call);
            }
        }
        return result;
    }

    /** Mapper XML의 namespace + 요소 id에 맞는 Mapper 인터페이스 메서드. */
    public Optional<MethodInfo> mapperMethod(String namespace, String statementId) {
        return methods.stream()
                .filter(m -> m.ownerFqcn().equals(namespace) && m.name().equals(statementId))
                .findFirst();
    }

    public boolean isProjectEnum(String fqcn) {
        TypeInfo type = types.get(fqcn);
        return type != null && type.kind() == TypeKind.ENUM;
    }

    private Set<String> allSuperTypes(String fqcn) {
        Set<String> seen = new HashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(fqcn);
        while (!queue.isEmpty()) {
            TypeInfo type = types.get(queue.poll());
            if (type == null) {
                continue;
            }
            for (String parent : type.superTypes()) {
                if (seen.add(parent)) {
                    queue.add(parent);
                }
            }
        }
        return seen;
    }
}
