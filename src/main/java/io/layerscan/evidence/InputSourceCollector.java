package io.layerscan.evidence;

import io.layerscan.detect.code.JspOutputDetector;
import io.layerscan.detect.code.ResponseBodyOutputDetector;
import io.layerscan.detect.code.SqlDollarDetector;
import io.layerscan.index.ArgValue;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.SourceIndex.CallSite;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Location;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * 축 ① 입력 출처 (SQLI, XSS JSP). SQLI는 Mapper XML의 {@code ${name}}에 들어가는 값이 어디서 오는지 찾는다.
 * XSS는 JSP 출력 지점의 EL·식 모양만 본다 ({@link #evaluateJsp}).
 *
 * <p>값을 <b>가공 없이 그대로 넘기는</b> 경우에만 직접 호출부로 올라간다 (최대 {@value #MAX_DEPTH}단계).
 * 중간에 가공이 있으면 멈추고 UNKNOWN으로 두되, 그때까지 찾은 호출부는 trace에 남긴다 (설계 11장 G: 호출부 목록).</p>
 */
public final class InputSourceCollector implements EvidenceCollector {

    static final int MAX_DEPTH = 3;

    private static final Set<String> HANDLER_TYPES = Set.of("Controller", "RestController");
    private static final Set<String> HANDLER_MAPPINGS = Set.of(
            "RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping");
    private static final Set<String> REQUEST_ANNOTATIONS = Set.of(
            "RequestParam", "PathVariable", "RequestHeader", "CookieValue");
    private static final Set<String> SIMPLE_TYPES = Set.of(
            "String", "Integer", "Long", "Short", "Byte", "Double", "Float", "Boolean", "Character");

    /** 한 갈래의 추적 결과. */
    private record Outcome(Effect effect, Strength strength, String summary, Location location, int depth,
                           List<TraceStep> trace) {
    }

    private static final Pattern REQUEST_EL = Pattern.compile(
            "(param|paramValues|header|headerValues|cookie)\\s*(?:\\.\\s*([A-Za-z_$][\\w$]*)|\\[\\s*['\"]([^'\"]+)['\"]\\s*])");
    private static final Pattern LITERAL_EL = Pattern.compile("'[^']*'|\"[^\"]*\"|-?\\d+(?:\\.\\d+)?|true|false|null");
    private static final Pattern REQUEST_EXPRESSION = Pattern.compile(
            "request\\s*\\.\\s*getParameter\\s*\\(\\s*\"([^\"]*)\"\\s*\\)");
    private static final Pattern LITERAL_EXPRESSION = Pattern.compile("\"(?:[^\"\\\\]|\\\\.)*\"|-?\\d+(?:\\.\\d+)?[lLfFdD]?");

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        // 내장 탐지기(CODE-001·CODE-002)가 아닌 경고(외부 SARIF 등)는 이번 범위 밖이다.
        if (alert.category() == Category.SQLI) {
            return SqlDollarDetector.refOf(alert, index.mappers())
                    .map(ref -> List.of(evaluate(ref, index.sources())))
                    .orElse(List.of());
        }
        if (alert.category() == Category.XSS) {
            Optional<JspIndex.OutputPoint> jsp = JspOutputDetector.refOf(alert, index.jsps());
            if (jsp.isPresent()) {
                return List.of(evaluateJsp(jsp.get()));
            }
            return ResponseBodyOutputDetector.refOf(alert, index.sources())
                    .map(ref -> List.of(evaluateResponseBody(ref)))
                    .orElse(List.of());
        }
        return List.of();
    }

    /**
     * JSP 출력 지점의 값 출처. 그 줄의 식 모양만 본다 (scope LINE).
     * 모델 속성을 컨트롤러의 model.addAttribute까지 따라가는 것은 이번 범위 밖이다.
     */
    Evidence evaluateJsp(JspIndex.OutputPoint point) {
        Location here = new FileLocation(point.path(), point.line());
        String expression = point.expression();
        if (point.kind() == JspIndex.Kind.EL) {
            Matcher request = REQUEST_EL.matcher(expression);
            if (request.matches()) {
                String name = request.group(2) != null ? request.group(2) : request.group(3);
                return lineEvidence(Effect.RAISES, Strength.STRONG,
                        "요청 값 " + expression + " (" + requestKind(request.group(1)) + " " + name + ")", here);
            }
            if (LITERAL_EL.matcher(expression).matches()) {
                return lineEvidence(Effect.LOWERS, Strength.STRONG, "상수 (" + expression + ")", here);
            }
            return lineEvidence(Effect.UNKNOWN, Strength.WEAK,
                    "모델 속성 - 컨트롤러 추적은 이번 범위 밖 (" + expression + ")", here);
        }
        Matcher request = REQUEST_EXPRESSION.matcher(expression);
        if (request.matches()) {
            return lineEvidence(Effect.RAISES, Strength.STRONG,
                    "요청 값 " + expression + " (요청 파라미터 " + request.group(1) + ")", here);
        }
        if (LITERAL_EXPRESSION.matcher(expression).matches()) {
            return lineEvidence(Effect.LOWERS, Strength.STRONG, "상수 (" + expression + ")", here);
        }
        return lineEvidence(Effect.UNKNOWN, Strength.WEAK, "스크립틀릿 값 - 추적은 이번 범위 밖 (" + expression + ")", here);
    }

    private static String requestKind(String implicitObject) {
        return switch (implicitObject) {
            case "param", "paramValues" -> "요청 파라미터";
            case "header", "headerValues" -> "요청 헤더";
            default -> "쿠키";
        };
    }

    private static Evidence lineEvidence(Effect effect, Strength strength, String summary, Location location) {
        return new Evidence(Axis.INPUT_SOURCE, effect, strength, summary, location, ContextScope.LINE, List.of());
    }

    Evidence evaluate(MapperXmlIndex.DollarRef ref, SourceIndex sources) {
        String placeholder = "${" + ref.name() + "}";
        FileLocation xml = new FileLocation(ref.path(), ref.line());
        List<TraceStep> trace = new ArrayList<>();
        trace.add(new TraceStep(xml, placeholder + " - " + simpleName(ref.namespace()) + "." + ref.statementId()));

        if (ref.name().contains(".")) {
            return unknown(placeholder + "는 VO 속성 - 이번 범위 밖", xml, trace);
        }
        Optional<MethodInfo> found = sources.mapperMethod(ref.namespace(), ref.statementId());
        if (found.isEmpty()) {
            return unknown(placeholder + ": Mapper 메서드 " + simpleName(ref.namespace()) + "."
                    + ref.statementId() + "를 찾지 못함", xml, trace);
        }
        MethodInfo mapper = found.get();
        int index = atParamIndex(mapper, ref.name());
        Location mapperLocation = new FileLocation(mapper.path(), mapper.startLine());
        trace.add(new TraceStep(mapperLocation, "Mapper 메서드 " + mapper.displayName()
                + (index >= 0 ? " - @Param(\"" + ref.name() + "\")는 " + (index + 1) + "번째 인자" : "")));
        if (index < 0) {
            return unknown(placeholder + "는 VO 속성 - 이번 범위 밖 (@Param 없음)", mapperLocation, trace);
        }

        Outcome outcome = traceCallers(mapper, index, 1, placeholder, sources);
        trace.addAll(outcome.trace());
        return new Evidence(Axis.INPUT_SOURCE, outcome.effect(), outcome.strength(), outcome.summary(),
                outcome.location(), outcome.depth() > 1 ? ContextScope.CALLERS : ContextScope.FILE, trace);
    }

    /** 그 메서드의 호출부마다 index번째 인자를 분류하고 결과를 합친다. */
    private Outcome traceCallers(MethodInfo method, int index, int depth, String placeholder, SourceIndex sources) {
        List<CallSite> sites = sources.callersOf(method);
        if (sites.isEmpty()) {
            return new Outcome(Effect.UNKNOWN, Strength.WEAK,
                    placeholder + ": 호출부를 찾지 못함 (" + method.displayName() + ")",
                    new FileLocation(method.path(), method.startLine()), depth, List.of());
        }
        List<Outcome> outcomes = new ArrayList<>();
        for (CallSite site : sites) {
            TraceStep step = new TraceStep(new FileLocation(site.caller().path(), site.line()),
                    "[" + depth + "단계] " + site.caller().displayName() + " → " + site.text());
            Outcome outcome = index < site.args().size()
                    ? classify(site, site.args().get(index), depth, placeholder, sources)
                    : unknown(placeholder + ": 인자 위치가 맞지 않음 (" + site.text() + ")",
                    new FileLocation(site.caller().path(), site.line()), depth);
            List<TraceStep> branch = new ArrayList<>();
            branch.add(step);
            branch.addAll(outcome.trace());
            outcomes.add(new Outcome(outcome.effect(), outcome.strength(), outcome.summary(), outcome.location(),
                    outcome.depth(), branch));
        }
        return combine(outcomes, placeholder);
    }

    private Outcome classify(CallSite site, ArgValue arg, int depth, String placeholder, SourceIndex sources) {
        MethodInfo caller = site.caller();
        String where = caller.displayName();
        FileLocation argLocation = new FileLocation(caller.path(), arg.line() > 0 ? arg.line() : site.line());

        if (arg instanceof ArgValue.Literal || arg instanceof ArgValue.Constant) {
            return lowers(placeholder + "에는 상수만 들어감 (" + arg.text() + ", " + where + ")", argLocation, depth);
        }
        if (arg instanceof ArgValue.CallOnVar call && sources.isProjectEnum(call.receiverType())) {
            return lowers(placeholder + "에는 enum 화이트리스트에서 나온 값만 들어감 (" + call.text() + ", " + where + ")",
                    argLocation, depth);
        }
        if (arg instanceof ArgValue.LocalVar local) {
            if (sources.isProjectEnum(local.declaredType())) {
                return lowers(placeholder + "에는 enum 화이트리스트에서 나온 값만 들어감 (" + local.name() + ": "
                        + simpleName(local.declaredType()) + ", " + where + ")", argLocation, depth);
            }
            return classifyLocal(site, local, depth, placeholder, sources);
        }
        if (arg instanceof ArgValue.RequestParameter request) {
            return raises("요청 파라미터 " + request.parameterName() + "(getParameter)가 가공 없이 " + placeholder
                    + "에 도달 (" + where + ", 호출부 " + depth + "단계)", argLocation, depth);
        }
        if (arg instanceof ArgValue.Param param) {
            ParamInfo info = caller.params().get(param.index());
            FileLocation paramLocation = new FileLocation(caller.path(), info.line());
            if (isHandler(caller, sources)) {
                if (isRequestValue(info)) {
                    return raises("요청 파라미터 " + requestName(info) + "가 가공 없이 " + placeholder + "에 도달 ("
                            + where + ", 호출부 " + depth + "단계)", paramLocation, depth);
                }
                return unknown(placeholder + ": 핸들러 파라미터 " + info.name() + "(" + simpleName(info.type())
                        + ")는 요청 값인지 알 수 없어 추적을 멈춤 (" + where + ")", paramLocation, depth);
            }
            if (depth >= MAX_DEPTH) {
                return unknown(placeholder + ": 추적 한도 " + MAX_DEPTH + "단계 초과 (" + where + ")",
                        paramLocation, depth);
            }
            return traceCallers(caller, param.index(), depth + 1, placeholder, sources);
        }
        return unknown(placeholder + ": 값이 가공되어 추적을 멈춤 (" + arg.text() + ", " + where + ")",
                argLocation, depth);
    }

    /**
     * 지역 변수: 초기값·대입값마다 인자와 같은 표로 분류하고 합친다.
     * 모두 상수·enum이면 LOWERS, 하나라도 요청 값(RAISES/STRONG)이면 RAISES, 그 밖은 UNKNOWN.
     * (대입값 안의 지역 변수는 색인할 때 펼치지 않으므로 "그 밖"으로 분류된다.)
     */
    private Outcome classifyLocal(CallSite site, ArgValue.LocalVar local, int depth, String placeholder,
                                  SourceIndex sources) {
        String path = site.caller().path();
        String where = site.caller().displayName();
        List<ArgValue> values = local.assignments();
        String shown = local.name() + " = "
                + (values.isEmpty() ? "대입값 없음" : values.stream().map(ArgValue::text).collect(Collectors.joining(", ")))
                + ", " + where;
        FileLocation usage = new FileLocation(path, local.line() > 0 ? local.line() : site.line());
        if (values.isEmpty()) {
            return unknown(placeholder + ": 지역 변수 값을 찾지 못함 (" + shown + ")", usage, depth);
        }

        List<Outcome> outcomes = new ArrayList<>();
        for (ArgValue value : values) {
            outcomes.add(classify(site, value, depth, placeholder, sources));
        }
        List<TraceStep> trace = new ArrayList<>();
        outcomes.forEach(o -> trace.addAll(o.trace()));
        int maxDepth = outcomes.stream().mapToInt(Outcome::depth).max().orElse(depth);
        String ofMany = values.size() > 1
                ? " - 지역 변수 " + local.name() + "의 대입값 " + values.size() + "개 중 하나" : "";

        Optional<Outcome> raised = outcomes.stream()
                .filter(o -> o.effect() == Effect.RAISES && o.strength() == Strength.STRONG).findFirst();
        if (raised.isPresent()) {
            return new Outcome(Effect.RAISES, Strength.STRONG, raised.get().summary() + ofMany,
                    raised.get().location(), maxDepth, trace);
        }
        if (outcomes.stream().allMatch(o -> o.effect() == Effect.LOWERS)) {
            boolean allConstant = values.stream()
                    .allMatch(v -> v instanceof ArgValue.Literal || v instanceof ArgValue.Constant);
            boolean allEnum = values.stream()
                    .allMatch(v -> v instanceof ArgValue.CallOnVar c && sources.isProjectEnum(c.receiverType()));
            String kind = allConstant ? "상수만" : allEnum ? "enum 화이트리스트에서 나온 값만" : "상수·enum 값만";
            Strength strength = outcomes.stream().allMatch(o -> o.strength() == Strength.STRONG)
                    ? Strength.STRONG : Strength.WEAK;
            return new Outcome(Effect.LOWERS, strength, placeholder + "에는 " + kind + " 들어감 (" + shown + ")",
                    new FileLocation(path, values.get(0).line()), maxDepth, trace);
        }
        boolean processed = values.stream().anyMatch(v -> v instanceof ArgValue.Other);
        if (processed) {
            return new Outcome(Effect.UNKNOWN, Strength.WEAK,
                    placeholder + ": 값이 가공되어 추적을 멈춤 (" + shown + ")", usage, maxDepth, trace);
        }
        Outcome undecided = outcomes.stream().filter(o -> o.effect() != Effect.LOWERS).findFirst().orElseThrow();
        return new Outcome(Effect.UNKNOWN, Strength.WEAK, undecided.summary() + ofMany, undecided.location(),
                maxDepth, trace);
    }

    /**
     * 호출부가 여러 개일 때: 하나라도 RAISES/STRONG → RAISES/STRONG, 모두 LOWERS → LOWERS, 그 밖 → UNKNOWN.
     * trace에는 모든 갈래를 이어 붙인다.
     */
    private static Outcome combine(List<Outcome> outcomes, String placeholder) {
        if (outcomes.size() == 1) {
            return outcomes.get(0);
        }
        int n = outcomes.size();
        List<TraceStep> trace = new ArrayList<>();
        outcomes.forEach(o -> trace.addAll(o.trace()));
        int depth = outcomes.stream().mapToInt(Outcome::depth).max().orElse(1);

        Optional<Outcome> raised = outcomes.stream()
                .filter(o -> o.effect() == Effect.RAISES && o.strength() == Strength.STRONG).findFirst();
        if (raised.isPresent()) {
            return new Outcome(Effect.RAISES, Strength.STRONG, raised.get().summary() + " - 호출부 " + n + "개 중 하나",
                    raised.get().location(), depth, trace);
        }
        if (outcomes.stream().allMatch(o -> o.effect() == Effect.LOWERS)) {
            Strength strength = outcomes.stream().allMatch(o -> o.strength() == Strength.STRONG)
                    ? Strength.STRONG : Strength.WEAK;
            Outcome first = outcomes.get(0);
            return new Outcome(Effect.LOWERS, strength, first.summary() + " - 호출부 " + n + "개 모두 상수·enum",
                    first.location(), depth, trace);
        }
        Outcome undecided = outcomes.stream().filter(o -> o.effect() != Effect.LOWERS).findFirst().orElseThrow();
        return new Outcome(Effect.UNKNOWN, Strength.WEAK,
                placeholder + ": 호출부 " + n + "개 중 판정하지 못한 곳이 있음 - " + undecided.summary(),
                undecided.location(), depth, trace);
    }

    private static boolean isHandler(MethodInfo method, SourceIndex sources) {
        boolean controller = sources.type(method.ownerFqcn())
                .map(t -> t.annotations().stream().anyMatch(HANDLER_TYPES::contains))
                .orElse(false);
        return controller && method.annotations().stream().anyMatch(HANDLER_MAPPINGS::contains);
    }

    /**
     * {@code @ResponseBody} 문자열 반환의 값 출처. return 식에 파라미터가 가공 없이(식 전체 또는 + 연결의 항) 나올 때만 본다.
     * 메서드 안에서 가공한 값({@code name.trim()} 등)은 따라가지 않는다 → UNKNOWN.
     */
    Evidence evaluateResponseBody(ResponseBodyOutputDetector.Ref ref) {
        MethodInfo method = ref.handler().method();
        SourceIndex.ReturnPoint point = ref.point();
        Location here = new FileLocation(method.path(), point.line());
        for (String name : point.directParams()) {
            ParamInfo param = method.params().stream().filter(p -> p.name().equals(name)).findFirst().orElse(null);
            if (param != null && isRequestValue(param)) {
                boolean annotated = param.annotations().keySet().stream().anyMatch(REQUEST_ANNOTATIONS::contains);
                return lineEvidence(Effect.RAISES, Strength.STRONG,
                        "요청 값 " + requestName(param) + (annotated ? "" : " (어노테이션 없는 바인딩)"), here);
            }
        }
        String why = point.directParams().isEmpty()
                ? "값이 가공되어 추적을 멈춤 (" + point.text() + ")"
                : "요청 값인지 알 수 없는 파라미터 (" + String.join(", ", point.directParams()) + ")";
        return lineEvidence(Effect.UNKNOWN, Strength.WEAK, why, here);
    }

    /** 요청에서 바로 바인딩되는 파라미터인가: 요청 어노테이션이 있거나, 어노테이션 없는 String·래퍼 타입. */
    private static boolean isRequestValue(ParamInfo param) {
        if (param.annotations().keySet().stream().anyMatch(REQUEST_ANNOTATIONS::contains)) {
            return true;
        }
        return param.annotations().isEmpty() && SIMPLE_TYPES.contains(simpleName(param.type()));
    }

    private static String requestName(ParamInfo param) {
        for (String annotation : REQUEST_ANNOTATIONS) {
            String value = param.annotations().get(annotation);
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return param.name();
    }

    private static int atParamIndex(MethodInfo method, String name) {
        for (int i = 0; i < method.params().size(); i++) {
            if (name.equals(method.params().get(i).annotations().get("Param"))) {
                return i;
            }
        }
        return -1;
    }

    private static Outcome raises(String summary, Location location, int depth) {
        return new Outcome(Effect.RAISES, Strength.STRONG, summary, location, depth, List.of());
    }

    private static Outcome lowers(String summary, Location location, int depth) {
        return new Outcome(Effect.LOWERS, Strength.STRONG, summary, location, depth, List.of());
    }

    private static Outcome unknown(String summary, Location location, int depth) {
        return new Outcome(Effect.UNKNOWN, Strength.WEAK, summary, location, depth, List.of());
    }

    private static Evidence unknown(String summary, Location location, List<TraceStep> trace) {
        return new Evidence(Axis.INPUT_SOURCE, Effect.UNKNOWN, Strength.WEAK, summary, location,
                ContextScope.FILE, trace);
    }

    private static String simpleName(String name) {
        return name.substring(name.lastIndexOf('.') + 1);
    }
}
