package io.layerscan.index;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import io.layerscan.model.FileLocation;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Spring Boot {@code FilterRegistrationBean} 등록을 읽는다 (JavaParser). {@link FilterIndex#with}로 합친다.
 *
 * <p>{@code @Bean} 메서드 안의 {@code new FilterRegistrationBean}만 본다. 빈으로 등록되지 않는 곳의 생성은 등록이 아니다.</p>
 * <ul>
 *   <li>필터 클래스: 생성자 첫 인자 또는 {@code setFilter(...)}의 {@code new X()}. 그 밖(변수 등)이면 null.</li>
 *   <li>url-pattern: {@code addUrlPatterns("...")}·{@code setUrlPatterns(Arrays.asList("..."))}의 문자열 리터럴.
 *       리터럴이 아니거나 servlet name으로 매핑하면 "범위 미확인"이다.</li>
 *   <li>패턴을 하나도 정하지 않으면 Spring Boot 기본값 {@code /*}로 기록한다.</li>
 * </ul>
 *
 * <p>JavaSourceIndexer와 따로 파일을 다시 파싱한다 (JavaSourceIndexer는 이번 단계에서 바꾸지 않기 때문).</p>
 */
public final class BootFilterScanner {

    private static final String REGISTRATION = "FilterRegistrationBean";
    private static final Set<String> LIST_FACTORIES = Set.of("asList", "of", "singletonList");

    public List<FilterIndex.RegisteredFilter> scan(Path srcRoot, ModuleLocator modules) throws IOException {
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
        List<FilterIndex.RegisteredFilter> result = new ArrayList<>();
        for (Path file : files) {
            String text = Files.readString(file);
            if (!text.contains(REGISTRATION)) {
                continue;
            }
            ParseResult<CompilationUnit> parsed = parser.parse(text);
            if (parsed.isSuccessful() && parsed.getResult().isPresent()) {
                String path = RelativePaths.relative(root, file);
                result.addAll(scanSource(path, parsed.getResult().get(), modules.moduleOf(path)));
            }
        }
        return result;
    }

    /** 파싱한 Java 파일 하나의 등록. */
    static List<FilterIndex.RegisteredFilter> scanSource(String path, CompilationUnit cu, String module) {
        List<FilterIndex.RegisteredFilter> result = new ArrayList<>();
        for (MethodDeclaration method : cu.findAll(MethodDeclaration.class)) {
            if (!isBeanMethod(method)) {
                continue;
            }
            for (ObjectCreationExpr creation : method.findAll(ObjectCreationExpr.class)) {
                if (creation.getType().getNameAsString().equals(REGISTRATION)) {
                    result.add(registration(path, module, method, creation));
                }
            }
        }
        return result;
    }

    private static boolean isBeanMethod(MethodDeclaration method) {
        for (AnnotationExpr annotation : method.getAnnotations()) {
            if (annotation.getName().getIdentifier().equals("Bean")) {
                return true;
            }
        }
        return false;
    }

    private static FilterIndex.RegisteredFilter registration(String path, String module, MethodDeclaration method,
                                                             ObjectCreationExpr creation) {
        String filterClass = creation.getArguments().isEmpty() ? null : newedClass(creation.getArgument(0));
        List<String> patterns = new ArrayList<>();
        boolean patternsSet = false;
        boolean scopeUnknown = false;

        String variable = assignedVariable(creation);
        if (variable != null) {
            for (MethodCallExpr call : method.findAll(MethodCallExpr.class)) {
                if (call.getScope().isEmpty() || !call.getScope().get().isNameExpr()
                        || !call.getScope().get().asNameExpr().getNameAsString().equals(variable)) {
                    continue;
                }
                switch (call.getNameAsString()) {
                    case "setFilter" -> filterClass = call.getArguments().isEmpty()
                            ? null : newedClass(call.getArgument(0));
                    case "addUrlPatterns" -> {
                        patternsSet = true;
                        scopeUnknown |= !addLiterals(call.getArguments(), patterns);
                    }
                    case "setUrlPatterns" -> {
                        patternsSet = true;
                        boolean literal = call.getArguments().size() == 1
                                && call.getArgument(0).isMethodCallExpr()
                                && LIST_FACTORIES.contains(call.getArgument(0).asMethodCallExpr().getNameAsString())
                                && addLiterals(call.getArgument(0).asMethodCallExpr().getArguments(), patterns);
                        scopeUnknown |= !literal;
                    }
                    case "addServletNames", "setServletNames", "addServletRegistrationBeans",
                         "setServletRegistrationBeans" -> scopeUnknown = true;
                    default -> {
                    }
                }
            }
        }
        if (creation.getArguments().size() > 1) {
            // 생성자의 두 번째 인자부터는 ServletRegistrationBean이다 → 서블릿 단위 매핑이라 범위 미확인
            scopeUnknown = true;
        }
        if (!patternsSet && !scopeUnknown) {
            patterns.add("/*");
        }
        int line = creation.getBegin().map(p -> p.line).orElse(0);
        return new FilterIndex.RegisteredFilter(module, filterClass, patterns, scopeUnknown,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN, new FileLocation(path, line));
    }

    /** {@code new X()}이면 X, 아니면 null. */
    private static String newedClass(Expression expression) {
        return expression.isObjectCreationExpr()
                ? expression.asObjectCreationExpr().getType().getNameWithScope() : null;
    }

    /** 모든 인자가 문자열 리터럴이면 patterns에 더하고 true. */
    private static boolean addLiterals(List<Expression> arguments, List<String> patterns) {
        List<String> values = new ArrayList<>();
        for (Expression argument : arguments) {
            if (!argument.isStringLiteralExpr()) {
                return false;
            }
            values.add(argument.asStringLiteralExpr().asString());
        }
        patterns.addAll(values);
        return true;
    }

    /** {@code X r = new FilterRegistrationBean(...)} 또는 {@code r = new ...}의 r. 바로 반환하면 null. */
    private static String assignedVariable(ObjectCreationExpr creation) {
        Node parent = creation.getParentNode().orElse(null);
        if (parent instanceof VariableDeclarator declarator) {
            return declarator.getNameAsString();
        }
        if (parent instanceof AssignExpr assign && assign.getTarget().isNameExpr()) {
            return assign.getTarget().asNameExpr().getNameAsString();
        }
        return null;
    }
}
