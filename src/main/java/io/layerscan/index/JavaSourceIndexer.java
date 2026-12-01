package io.layerscan.index;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.NodeList;
import com.github.javaparser.ast.body.AnnotationDeclaration;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.EnumDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.RecordDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.LambdaExpr;
import com.github.javaparser.ast.expr.MemberValuePair;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.NormalAnnotationExpr;
import com.github.javaparser.ast.expr.SingleMemberAnnotationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.stmt.ReturnStmt;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import com.github.javaparser.ast.type.Type;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * JavaParser로 --src 아래의 *.java를 읽어 {@link SourceIndex}를 만든다. Symbol Solver는 쓰지 않는다.
 *
 * <p>타입 이름 해석 순서: 같은 파일에 선언된 타입 → 단일 타입 import → 같은 패키지 → 와일드카드 import → java.lang.
 * (단일 타입 import를 같은 패키지보다 먼저 보는 것은 Java 언어 규칙과 같다.)</p>
 *
 * <p>호출 대상은 받는 쪽 표현식(this, 지역 변수·파라미터·필드의 선언 타입, 타입 이름)으로 타입을 찾고,
 * 메서드 이름과 인자 수가 정확히 하나만 맞을 때만 연결한다. 해석하지 못한 호출은 버리고 수만 센다.</p>
 */
public final class JavaSourceIndexer {

    private static final Set<String> JAVA_LANG = Set.of(
            "String", "Integer", "Long", "Short", "Byte", "Double", "Float", "Boolean", "Character",
            "Object", "Number", "StringBuilder", "StringBuffer", "Math", "System", "Enum", "Iterable",
            "Exception", "RuntimeException", "IllegalArgumentException", "IllegalStateException", "Thread");

    private record ParsedFile(String path, CompilationUnit cu) {
    }

    /** 타입 하나의 색인 중간 정보. */
    private static final class TypeEntry {
        final String fqcn;
        final TypeDeclaration<?> node;
        final ParsedFile file;
        final Map<String, String> fieldTypes = new LinkedHashMap<>();
        final Map<String, String> constants = new HashMap<>();

        TypeEntry(String fqcn, TypeDeclaration<?> node, ParsedFile file) {
            this.fqcn = fqcn;
            this.node = node;
            this.file = file;
        }
    }

    private final Map<String, TypeEntry> entries = new LinkedHashMap<>();
    private final Map<String, SourceIndex.TypeInfo> typeInfos = new LinkedHashMap<>();
    private final Map<String, List<SourceIndex.MethodInfo>> methodsByOwner = new HashMap<>();
    /** 메서드 선언 노드와 색인 정보. 호출 지점 순서가 매번 같도록 선언 순서를 지킨다. */
    private record MethodNode(MethodDeclaration node, SourceIndex.MethodInfo info, TypeEntry owner) {
    }

    private final List<MethodNode> methodNodes = new ArrayList<>();
    private final List<SourceIndex.HandlerInfo> handlers = new ArrayList<>();
    private int unresolvedCalls;
    private int externalCalls;

    public SourceIndex index(Path srcRoot) throws IOException {
        entries.clear();
        typeInfos.clear();
        methodsByOwner.clear();
        methodNodes.clear();
        handlers.clear();
        unresolvedCalls = 0;
        externalCalls = 0;
        Path root = srcRoot.toAbsolutePath().normalize();
        List<Path> files;
        try (Stream<Path> walk = Files.walk(root)) {
            files = walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".java"))
                    .filter(p -> !RelativePaths.isUnderGit(RelativePaths.relative(root, p)))
                    .sorted()
                    .toList();
        }

        JavaParser parser = new JavaParser(new ParserConfiguration()
                .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_21));
        List<ParsedFile> parsed = new ArrayList<>();
        int failures = 0;
        for (Path file : files) {
            ParseResult<CompilationUnit> result = parser.parse(file);
            if (result.isSuccessful() && result.getResult().isPresent()) {
                parsed.add(new ParsedFile(RelativePaths.relative(root, file), result.getResult().get()));
            } else {
                failures++;
            }
        }

        // 1단계: 타입 이름부터 모두 모은다 (다른 파일의 타입을 해석하려면 먼저 알아야 한다).
        for (ParsedFile file : parsed) {
            for (TypeDeclaration<?> type : file.cu().findAll(TypeDeclaration.class)) {
                String fqcn = fqcnOf(file.cu(), type);
                entries.put(fqcn, new TypeEntry(fqcn, type, file));
            }
        }
        // 2단계: 필드·상위 타입·메서드
        for (TypeEntry entry : entries.values()) {
            indexMembers(entry);
        }
        // 3단계: 호출 지점
        List<SourceIndex.CallSite> calls = new ArrayList<>();
        for (MethodNode method : methodNodes) {
            indexCalls(method.node(), method.info(), method.owner(), calls);
        }

        List<SourceIndex.MethodInfo> methods = new ArrayList<>();
        methodsByOwner.values().forEach(methods::addAll);
        return new SourceIndex(new ArrayList<>(typeInfos.values()), methods, calls, handlers,
                new SourceIndex.Stats(files.size(), failures, unresolvedCalls, externalCalls));
    }

    // ---------------------------------------------------------------- 타입·멤버

    private void indexMembers(TypeEntry entry) {
        Resolver resolver = new Resolver(entry.file.cu(), entry.fqcn);
        TypeDeclaration<?> type = entry.node;
        boolean isInterface = type instanceof ClassOrInterfaceDeclaration c && c.isInterface();

        for (FieldDeclaration field : type.getFields()) {
            boolean constant = isInterface || (field.isStatic() && field.isFinal());
            for (VariableDeclarator variable : field.getVariables()) {
                entry.fieldTypes.put(variable.getNameAsString(), resolver.resolve(typeName(variable.getType())));
                Optional<Expression> init = variable.getInitializer();
                if (constant && init.isPresent() && init.get().isLiteralExpr()) {
                    entry.constants.put(variable.getNameAsString(), init.get().toString());
                }
            }
        }

        List<String> superTypes = new ArrayList<>();
        for (ClassOrInterfaceType parent : superTypesOf(type)) {
            superTypes.add(resolver.resolve(parent.getNameWithScope()));
        }

        typeInfos.put(entry.fqcn, new SourceIndex.TypeInfo(entry.fqcn, kindOf(type), entry.file.path(),
                annotations(type.getAnnotations()).keySet(), entry.fieldTypes, superTypes));

        List<SourceIndex.MethodInfo> owned = methodsByOwner.computeIfAbsent(entry.fqcn, k -> new ArrayList<>());
        for (MethodDeclaration method : type.getMethods()) {
            List<SourceIndex.ParamInfo> params = new ArrayList<>();
            for (Parameter parameter : method.getParameters()) {
                params.add(new SourceIndex.ParamInfo(parameter.getNameAsString(),
                        resolver.resolve(typeName(parameter.getType())),
                        annotations(parameter.getAnnotations()), lineOf(parameter)));
            }
            SourceIndex.MethodInfo info = new SourceIndex.MethodInfo(entry.fqcn, method.getNameAsString(), params,
                    annotations(method.getAnnotations()).keySet(), entry.file.path(),
                    lineOf(method), method.getEnd().map(p -> p.line).orElse(lineOf(method)));
            owned.add(info);
            methodNodes.add(new MethodNode(method, info, entry));
            if (isHandler(type, method)) {
                handlers.add(handlerInfo(type, method, info));
            }
        }
    }

    // ---------------------------------------------------------------- 핸들러 (P2-2b-B)

    private static final Set<String> CONTROLLERS = Set.of("Controller", "RestController");
    private static final Set<String> MAPPINGS = Set.of(
            "RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping");

    private static boolean isHandler(TypeDeclaration<?> type, MethodDeclaration method) {
        return findAnnotation(type.getAnnotations(), CONTROLLERS).isPresent()
                && findAnnotation(method.getAnnotations(), MAPPINGS).isPresent();
    }

    /**
     * 요청 경로(클래스 @RequestMapping + 메서드 매핑의 value·path 리터럴), 응답 본문 여부, produces, 반환 타입,
     * return 문을 모은다. 리터럴이 아닌 경로·produces는 null(모름)이다.
     */
    private static SourceIndex.HandlerInfo handlerInfo(TypeDeclaration<?> type, MethodDeclaration method,
                                                       SourceIndex.MethodInfo info) {
        Optional<AnnotationExpr> classMapping = findAnnotation(type.getAnnotations(), Set.of("RequestMapping"));
        AnnotationExpr methodMapping = findAnnotation(method.getAnnotations(), MAPPINGS).orElseThrow();
        // Optional.map은 null 결과를 "없음"으로 바꾸므로 쓰지 않는다 (리터럴이 아닌 클래스 경로 = 모름 = null).
        String classPath = classMapping.isPresent() ? mappingPath(classMapping.get()) : "";
        String methodPath = mappingPath(methodMapping);
        String requestPath = classPath == null || methodPath == null ? null : joinPath(classPath, methodPath);

        boolean responseBody = findAnnotation(method.getAnnotations(), Set.of("ResponseBody")).isPresent()
                || findAnnotation(type.getAnnotations(), Set.of("RestController", "ResponseBody")).isPresent();

        String produces = literals(memberValue(methodMapping, "produces"));
        if (produces == null && classMapping.isPresent()) {
            produces = literals(memberValue(classMapping.get(), "produces"));
        }

        Set<String> params = new LinkedHashSet<>();
        info.params().forEach(p -> params.add(p.name()));
        List<SourceIndex.ReturnPoint> returns = new ArrayList<>();
        for (ReturnStmt statement : method.findAll(ReturnStmt.class)) {
            if (statement.getExpression().isEmpty() || !directlyIn(statement, method)) {
                continue;
            }
            Expression expression = statement.getExpression().get();
            List<String> used = new ArrayList<>();
            for (NameExpr name : expression.findAll(NameExpr.class)) {
                if (params.contains(name.getNameAsString()) && !used.contains(name.getNameAsString())) {
                    used.add(name.getNameAsString());
                }
            }
            List<String> direct = new ArrayList<>();
            directParams(expression, params, direct);
            returns.add(new SourceIndex.ReturnPoint(lineOf(statement), expression.toString(), used, direct));
        }
        return new SourceIndex.HandlerInfo(info, requestPath, responseBody, produces, method.getType().asString(),
                returns);
    }

    /** return 문이 그 메서드 본문에 바로 속하는가 (람다·익명 클래스 안의 return은 아님). */
    private static boolean directlyIn(Node node, MethodDeclaration method) {
        Node current = node.getParentNode().orElse(null);
        while (current != null && current != method) {
            if (current instanceof LambdaExpr || current instanceof MethodDeclaration) {
                return false;
            }
            current = current.getParentNode().orElse(null);
        }
        return current == method;
    }

    /** 가공 없이 나오는 파라미터: 식 전체이거나 + 연결의 항 (괄호 포함). */
    private static void directParams(Expression expression, Set<String> params, List<String> out) {
        if (expression.isEnclosedExpr()) {
            directParams(expression.asEnclosedExpr().getInner(), params, out);
        } else if (expression.isNameExpr()) {
            String name = expression.asNameExpr().getNameAsString();
            if (params.contains(name) && !out.contains(name)) {
                out.add(name);
            }
        } else if (expression.isBinaryExpr() && expression.asBinaryExpr().getOperator() == BinaryExpr.Operator.PLUS) {
            directParams(expression.asBinaryExpr().getLeft(), params, out);
            directParams(expression.asBinaryExpr().getRight(), params, out);
        }
    }

    private static Optional<AnnotationExpr> findAnnotation(NodeList<AnnotationExpr> annotations, Set<String> names) {
        for (AnnotationExpr annotation : annotations) {
            if (names.contains(annotation.getName().getIdentifier())) {
                return Optional.of(annotation);
            }
        }
        return Optional.empty();
    }

    /** 매핑 어노테이션의 경로: 단일 값 또는 value·path 속성. 속성이 없으면 "", 리터럴이 아니면 null. */
    private static String mappingPath(AnnotationExpr mapping) {
        Expression value = memberValue(mapping, "value");
        if (value == null) {
            value = memberValue(mapping, "path");
        }
        if (value == null) {
            return "";
        }
        if (value.isStringLiteralExpr()) {
            return value.asStringLiteralExpr().asString();
        }
        if (value.isArrayInitializerExpr() && value.asArrayInitializerExpr().getValues().size() == 1
                && value.asArrayInitializerExpr().getValues().get(0).isStringLiteralExpr()) {
            return value.asArrayInitializerExpr().getValues().get(0).asStringLiteralExpr().asString();
        }
        return null;
    }

    /** 어노테이션 속성값. 단일 값 어노테이션은 "value"로 본다. 없으면 null. */
    private static Expression memberValue(AnnotationExpr annotation, String key) {
        if (annotation instanceof SingleMemberAnnotationExpr single) {
            return key.equals("value") ? single.getMemberValue() : null;
        }
        if (annotation instanceof NormalAnnotationExpr normal) {
            for (MemberValuePair pair : normal.getPairs()) {
                if (pair.getNameAsString().equals(key)) {
                    return pair.getValue();
                }
            }
        }
        return null;
    }

    /** 문자열 리터럴 또는 리터럴 배열이면 ", "로 이은 값, 아니면 null. */
    private static String literals(Expression value) {
        if (value == null) {
            return null;
        }
        if (value.isStringLiteralExpr()) {
            return value.asStringLiteralExpr().asString();
        }
        if (value.isArrayInitializerExpr()) {
            List<String> parts = new ArrayList<>();
            for (Expression element : value.asArrayInitializerExpr().getValues()) {
                if (!element.isStringLiteralExpr()) {
                    return null;
                }
                parts.add(element.asStringLiteralExpr().asString());
            }
            return parts.isEmpty() ? null : String.join(", ", parts);
        }
        return null;
    }

    /** "/board" + "/preview" → "/board/preview". 둘 다 비면 "/". */
    static String joinPath(String classPath, String methodPath) {
        String left = classPath.isEmpty() ? "" : (classPath.startsWith("/") ? classPath : "/" + classPath);
        if (left.endsWith("/")) {
            left = left.substring(0, left.length() - 1);
        }
        String right = methodPath.isEmpty() ? "" : (methodPath.startsWith("/") ? methodPath : "/" + methodPath);
        String joined = left + right;
        return joined.isEmpty() ? "/" : joined;
    }

    private static List<ClassOrInterfaceType> superTypesOf(TypeDeclaration<?> type) {
        List<ClassOrInterfaceType> result = new ArrayList<>();
        if (type instanceof ClassOrInterfaceDeclaration c) {
            result.addAll(c.getExtendedTypes());
            result.addAll(c.getImplementedTypes());
        } else if (type instanceof EnumDeclaration e) {
            result.addAll(e.getImplementedTypes());
        } else if (type instanceof RecordDeclaration r) {
            result.addAll(r.getImplementedTypes());
        }
        return result;
    }

    private static SourceIndex.TypeKind kindOf(TypeDeclaration<?> type) {
        if (type instanceof ClassOrInterfaceDeclaration c) {
            return c.isInterface() ? SourceIndex.TypeKind.INTERFACE : SourceIndex.TypeKind.CLASS;
        }
        if (type instanceof EnumDeclaration) {
            return SourceIndex.TypeKind.ENUM;
        }
        if (type instanceof RecordDeclaration) {
            return SourceIndex.TypeKind.RECORD;
        }
        if (type instanceof AnnotationDeclaration) {
            return SourceIndex.TypeKind.ANNOTATION;
        }
        return SourceIndex.TypeKind.CLASS;
    }

    private static String fqcnOf(CompilationUnit cu, TypeDeclaration<?> type) {
        Deque<String> names = new ArrayDeque<>();
        Node node = type;
        while (node != null) {
            if (node instanceof TypeDeclaration<?> t) {
                names.addFirst(t.getNameAsString());
            }
            node = node.getParentNode().orElse(null);
        }
        String pkg = cu.getPackageDeclaration().map(p -> p.getNameAsString()).orElse("");
        String joined = String.join(".", names);
        return pkg.isEmpty() ? joined : pkg + "." + joined;
    }

    // ---------------------------------------------------------------- 호출 지점

    private void indexCalls(MethodDeclaration method, SourceIndex.MethodInfo caller, TypeEntry owner,
                            List<SourceIndex.CallSite> out) {
        if (method.getBody().isEmpty()) {
            return;
        }
        MethodContext ctx = new MethodContext(method, caller, owner, new Resolver(owner.file.cu(), owner.fqcn));
        for (MethodCallExpr call : method.findAll(MethodCallExpr.class)) {
            if (enclosingMethod(call) != method) {
                continue;
            }
            String receiver = receiverType(call, ctx);
            Optional<SourceIndex.MethodInfo> target = findTarget(receiver, call.getNameAsString(),
                    call.getArguments().size());
            if (target.isEmpty()) {
                if (receiver != null && !entries.containsKey(receiver)) {
                    externalCalls++;
                } else {
                    unresolvedCalls++;
                }
                continue;
            }
            List<ArgValue> args = new ArrayList<>();
            for (Expression argument : call.getArguments()) {
                args.add(classify(argument, ctx, true));
            }
            out.add(new SourceIndex.CallSite(caller, target.get(), args, lineOf(call), call.toString()));
        }
    }

    private static MethodDeclaration enclosingMethod(Node node) {
        Node current = node.getParentNode().orElse(null);
        while (current != null && !(current instanceof MethodDeclaration)) {
            current = current.getParentNode().orElse(null);
        }
        return (MethodDeclaration) current;
    }

    private String receiverType(MethodCallExpr call, MethodContext ctx) {
        if (call.getScope().isEmpty()) {
            return ctx.owner.fqcn;
        }
        Expression scope = call.getScope().get();
        if (scope.isThisExpr()) {
            return ctx.owner.fqcn;
        }
        if (scope.isNameExpr()) {
            String name = scope.asNameExpr().getNameAsString();
            String variableType = ctx.variableType(name);
            if (variableType != null) {
                return variableType;
            }
            // 변수가 아니면 타입 이름으로 보고 static 호출로 해석한다.
            return ctx.resolver.resolve(name);
        }
        if (scope.isFieldAccessExpr()) {
            FieldAccessExpr access = scope.asFieldAccessExpr();
            if (access.getScope().isThisExpr()) {
                return ctx.owner.fieldTypes.get(access.getNameAsString());
            }
        }
        return null;
    }

    /** 받는 타입부터 상위 타입 순서로, 이름과 인자 수가 맞는 메서드가 정확히 하나인 단계를 찾는다. */
    private Optional<SourceIndex.MethodInfo> findTarget(String receiver, String name, int argCount) {
        if (receiver == null) {
            return Optional.empty();
        }
        Set<String> seen = new HashSet<>();
        Deque<String> queue = new ArrayDeque<>(List.of(receiver));
        while (!queue.isEmpty()) {
            String type = queue.poll();
            if (!seen.add(type)) {
                continue;
            }
            List<SourceIndex.MethodInfo> matches = methodsByOwner.getOrDefault(type, List.of()).stream()
                    .filter(m -> m.name().equals(name) && m.params().size() == argCount)
                    .toList();
            if (matches.size() == 1) {
                return Optional.of(matches.get(0));
            }
            if (matches.size() > 1) {
                return Optional.empty();
            }
            SourceIndex.TypeInfo info = typeInfos.get(type);
            if (info != null) {
                queue.addAll(info.superTypes());
            }
        }
        return Optional.empty();
    }

    // ---------------------------------------------------------------- 인자 분류

    private ArgValue classify(Expression expr, MethodContext ctx, boolean expandLocal) {
        String text = expr.toString();
        int line = lineOf(expr);
        if (expr.isEnclosedExpr()) {
            return classify(expr.asEnclosedExpr().getInner(), ctx, expandLocal);
        }
        if (expr.isLiteralExpr()) {
            return new ArgValue.Literal(text, line);
        }
        if (expr.isNameExpr()) {
            String name = expr.asNameExpr().getNameAsString();
            if (ctx.locals.containsKey(name)) {
                if (!expandLocal) {
                    return new ArgValue.Other(text, line);
                }
                LocalVariable local = ctx.locals.get(name);
                List<ArgValue> assignments = new ArrayList<>();
                for (Expression value : local.values) {
                    assignments.add(classify(value, ctx, false));
                }
                return new ArgValue.LocalVar(name, local.type, assignments, text, line);
            }
            int index = ctx.paramIndex(name);
            if (index >= 0) {
                return new ArgValue.Param(index, name, text, line);
            }
            if (ctx.owner.constants.containsKey(name)) {
                return new ArgValue.Constant(text, line);
            }
            return new ArgValue.Other(text, line);
        }
        if (expr.isFieldAccessExpr()) {
            FieldAccessExpr access = expr.asFieldAccessExpr();
            TypeEntry holder = null;
            if (access.getScope().isThisExpr()) {
                holder = ctx.owner;
            } else if (access.getScope().isNameExpr()
                    && ctx.variableType(access.getScope().asNameExpr().getNameAsString()) == null) {
                holder = entries.get(ctx.resolver.resolve(access.getScope().asNameExpr().getNameAsString()));
            }
            if (holder != null && holder.constants.containsKey(access.getNameAsString())) {
                return new ArgValue.Constant(text, line);
            }
            return new ArgValue.Other(text, line);
        }
        if (expr.isMethodCallExpr()) {
            MethodCallExpr call = expr.asMethodCallExpr();
            if (call.getScope().isPresent() && call.getScope().get().isNameExpr()) {
                String variable = call.getScope().get().asNameExpr().getNameAsString();
                String type = ctx.variableType(variable);
                if (type != null) {
                    if (call.getNameAsString().equals("getParameter") && call.getArguments().size() == 1
                            && isServletRequest(type)) {
                        Expression arg = call.getArgument(0);
                        String parameter = arg.isStringLiteralExpr()
                                ? arg.asStringLiteralExpr().asString() : arg.toString();
                        return new ArgValue.RequestParameter(parameter, text, line);
                    }
                    return new ArgValue.CallOnVar(variable, type, call.getNameAsString(), text, line);
                }
            }
            return new ArgValue.Other(text, line);
        }
        return new ArgValue.Other(text, line);
    }

    private static boolean isServletRequest(String type) {
        return type.equals("HttpServletRequest") || type.endsWith(".HttpServletRequest");
    }

    /** 메서드 안의 지역 변수 하나: 선언 타입과, 초기값·대입값 표현식. */
    private record LocalVariable(String type, List<Expression> values) {
    }

    private final class MethodContext {
        final SourceIndex.MethodInfo info;
        final TypeEntry owner;
        final Resolver resolver;
        final Map<String, LocalVariable> locals = new HashMap<>();

        MethodContext(MethodDeclaration method, SourceIndex.MethodInfo info, TypeEntry owner, Resolver resolver) {
            this.info = info;
            this.owner = owner;
            this.resolver = resolver;
            // 이름이 같은 지역 변수가 여러 블록에 있으면 먼저 나온 선언을 쓴다 (근사).
            for (VariableDeclarator variable : method.findAll(VariableDeclarator.class)) {
                if (enclosingMethod(variable) != method || locals.containsKey(variable.getNameAsString())) {
                    continue;
                }
                List<Expression> values = new ArrayList<>();
                variable.getInitializer().ifPresent(values::add);
                locals.put(variable.getNameAsString(),
                        new LocalVariable(resolver.resolve(typeName(variable.getType())), values));
            }
            for (AssignExpr assign : method.findAll(AssignExpr.class)) {
                if (enclosingMethod(assign) != method || !assign.getTarget().isNameExpr()) {
                    continue;
                }
                LocalVariable local = locals.get(assign.getTarget().asNameExpr().getNameAsString());
                if (local == null) {
                    continue;
                }
                // 복합 대입(+= 등)은 값을 가공한 것이므로 식 전체를 대입값으로 둔다 → "그 밖"으로 분류된다.
                local.values.add(assign.getOperator() == AssignExpr.Operator.ASSIGN ? assign.getValue() : assign);
            }
        }

        int paramIndex(String name) {
            for (int i = 0; i < info.params().size(); i++) {
                if (info.params().get(i).name().equals(name)) {
                    return i;
                }
            }
            return -1;
        }

        /** 지역 변수 → 파라미터 → 필드 순서로 선언 타입을 찾는다. 변수가 아니면 null. */
        String variableType(String name) {
            LocalVariable local = locals.get(name);
            if (local != null) {
                return local.type;
            }
            int index = paramIndex(name);
            if (index >= 0) {
                return info.params().get(index).type();
            }
            return owner.fieldTypes.get(name);
        }
    }

    // ---------------------------------------------------------------- 타입 이름 해석

    private final class Resolver {
        private final String pkg;
        private final Map<String, String> singleImports = new HashMap<>();
        private final List<String> wildcardImports = new ArrayList<>();
        private final Set<String> fileTypes = new LinkedHashSet<>();

        Resolver(CompilationUnit cu, String currentFqcn) {
            this.pkg = cu.getPackageDeclaration().map(p -> p.getNameAsString()).orElse("");
            for (ImportDeclaration imp : cu.getImports()) {
                if (imp.isStatic()) {
                    continue;
                }
                String name = imp.getNameAsString();
                if (imp.isAsterisk()) {
                    wildcardImports.add(name);
                } else {
                    singleImports.put(name.substring(name.lastIndexOf('.') + 1), name);
                }
            }
            for (TypeDeclaration<?> type : cu.findAll(TypeDeclaration.class)) {
                fileTypes.add(fqcnOf(cu, type));
            }
        }

        String resolve(String name) {
            String base = stripGenerics(name);
            if (entries.containsKey(base)) {
                return base;
            }
            int dot = base.indexOf('.');
            if (dot > 0) {
                // Outer.Inner 형태: 앞부분을 해석하고 뒤를 붙인다.
                String head = resolve(base.substring(0, dot));
                String candidate = head + base.substring(dot);
                return entries.containsKey(candidate) ? candidate : base;
            }
            for (String fileType : fileTypes) {
                if (fileType.endsWith("." + base) || fileType.equals(base)) {
                    return fileType;
                }
            }
            if (singleImports.containsKey(base)) {
                return singleImports.get(base);
            }
            String samePackage = pkg.isEmpty() ? base : pkg + "." + base;
            if (entries.containsKey(samePackage)) {
                return samePackage;
            }
            for (String wildcard : wildcardImports) {
                if (entries.containsKey(wildcard + "." + base)) {
                    return wildcard + "." + base;
                }
            }
            if (JAVA_LANG.contains(base)) {
                return "java.lang." + base;
            }
            return base;
        }
    }

    private static String stripGenerics(String name) {
        int lt = name.indexOf('<');
        return (lt >= 0 ? name.substring(0, lt) : name).trim();
    }

    private static String typeName(Type type) {
        if (type.isClassOrInterfaceType()) {
            return type.asClassOrInterfaceType().getNameWithScope();
        }
        return type.asString();
    }

    // ---------------------------------------------------------------- 공통

    /** 어노테이션 단순 이름 → 값. 값은 단일 값, 또는 value·name 속성. 없으면 빈 문자열. */
    private static Map<String, String> annotations(NodeList<AnnotationExpr> list) {
        Map<String, String> result = new LinkedHashMap<>();
        for (AnnotationExpr annotation : list) {
            String value = "";
            if (annotation instanceof SingleMemberAnnotationExpr single) {
                value = stringValue(single.getMemberValue());
            } else if (annotation instanceof NormalAnnotationExpr normal) {
                for (String key : List.of("value", "name")) {
                    for (MemberValuePair pair : normal.getPairs()) {
                        if (value.isEmpty() && pair.getNameAsString().equals(key)) {
                            value = stringValue(pair.getValue());
                        }
                    }
                }
            }
            result.put(annotation.getName().getIdentifier(), value);
        }
        return result;
    }

    private static String stringValue(Expression expr) {
        return expr instanceof StringLiteralExpr literal ? literal.asString() : expr.toString();
    }

    private static int lineOf(Node node) {
        return node.getBegin().map(p -> p.line).orElse(0);
    }
}
