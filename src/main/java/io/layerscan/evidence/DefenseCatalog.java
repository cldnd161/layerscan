package io.layerscan.evidence;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * 방어로 인정할 필터 목록 ({@code defenses.yml}).
 *
 * <p>지금은 이 파일에 쓰는 형식만 읽는다: 들여쓰기로 나뉜 키({@code xss:} → {@code filters:})와
 * 그 아래 {@code - 값} 목록, {@code #} 주석. 일반 YAML 문법(흐름 목록 {@code [a, b]}, 따옴표, 여러 줄 값)은 지원하지 않는다.
 * 규칙표를 YAML로 옮기는 P4에서 YAML 라이브러리로 바꾼다.</p>
 */
public final class DefenseCatalog {

    private final Set<String> xssFilters;

    public DefenseCatalog(Set<String> xssFilters) {
        this.xssFilters = Set.copyOf(xssFilters);
    }

    /** 클래스패스의 {@code /defenses.yml}. */
    public static DefenseCatalog load() {
        try (InputStream in = DefenseCatalog.class.getResourceAsStream("/defenses.yml")) {
            if (in == null) {
                throw new IllegalStateException("defenses.yml을 찾을 수 없다");
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static DefenseCatalog parse(String text) {
        Map<String, List<String>> lists = readLists(text);
        return new DefenseCatalog(Set.copyOf(lists.getOrDefault("xss.filters", List.of())));
    }

    public Set<String> xssFilters() {
        return xssFilters;
    }

    /** 방어 목록과 어떻게 맞았는가. */
    public enum Match {
        /** 목록에 없음 */
        NONE,
        /** 한쪽이라도 단순 이름이라 클래스 이름만 일치 (같은 이름의 다른 클래스일 수 있음) */
        SIMPLE_NAME,
        /** FQCN끼리 일치 */
        QUALIFIED
    }

    /** FQCN끼리는 그대로, 한쪽이라도 단순 이름이면 단순 이름끼리 비교한다. */
    public Match match(String filterClass) {
        if (filterClass == null) {
            return Match.NONE;
        }
        String simple = simpleName(filterClass);
        boolean simpleMatched = false;
        for (String listed : xssFilters) {
            if (listed.contains(".") && filterClass.contains(".")) {
                if (listed.equals(filterClass)) {
                    return Match.QUALIFIED;
                }
            } else if (simpleName(listed).equals(simple)) {
                simpleMatched = true;
            }
        }
        return simpleMatched ? Match.SIMPLE_NAME : Match.NONE;
    }

    public boolean isXssFilter(String filterClass) {
        return match(filterClass) != Match.NONE;
    }

    public String describe() {
        return xssFilters.stream().map(DefenseCatalog::simpleName).sorted().collect(Collectors.joining(", "));
    }

    private static String simpleName(String name) {
        return name.substring(name.lastIndexOf('.') + 1);
    }

    /** "a.b" 경로 → 목록. 들여쓰기로 키 단계를 정한다. */
    static Map<String, List<String>> readLists(String text) {
        Map<String, List<String>> result = new LinkedHashMap<>();
        List<String> keys = new ArrayList<>();
        List<Integer> indents = new ArrayList<>();
        int lineNo = 0;
        for (String rawLine : text.split("\\R")) {
            lineNo++;
            int hash = rawLine.indexOf('#');
            String line = (hash >= 0 ? rawLine.substring(0, hash) : rawLine).stripTrailing();
            if (line.isBlank()) {
                continue;
            }
            int indent = line.length() - line.stripLeading().length();
            String content = line.strip();
            if (content.startsWith("- ")) {
                if (keys.isEmpty()) {
                    throw new IllegalArgumentException("defenses.yml " + lineNo + "행: 키 없이 목록 값이 있다");
                }
                result.computeIfAbsent(String.join(".", keys), k -> new ArrayList<>())
                        .add(content.substring(2).strip());
                continue;
            }
            if (!content.endsWith(":")) {
                throw new IllegalArgumentException("defenses.yml " + lineNo + "행: 지원하지 않는 형식: " + content);
            }
            while (!indents.isEmpty() && indents.get(indents.size() - 1) >= indent) {
                indents.remove(indents.size() - 1);
                keys.remove(keys.size() - 1);
            }
            keys.add(content.substring(0, content.length() - 1).strip());
            indents.add(indent);
        }
        return result;
    }
}
