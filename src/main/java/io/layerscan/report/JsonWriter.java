package io.layerscan.report;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * SARIF 출력용 작은 JSON 작성기 (JDK만, 12/3 P5-a: Jackson은 아직 의존성이 아니다).
 *
 * <p>받는 값: {@link Map}(키는 String, 넣은 순서대로 쓰므로 LinkedHashMap을 넘긴다), {@link List}, String,
 * Integer·Long, Boolean, null. 그 밖의 타입은 예외다 (모르는 값을 toString으로 흘리지 않는다).</p>
 *
 * <p>출력은 들여쓰기 2칸, 줄바꿈 '\n', 끝에 줄바꿈 하나. 같은 값이면 바이트 단위로 같은 문자열이 나온다.</p>
 */
public final class JsonWriter {

    private static final String INDENT = "  ";

    private JsonWriter() {
    }

    /** 값 하나를 JSON 문서로. 끝에 '\n'이 붙는다. */
    public static String write(Object value) {
        StringBuilder sb = new StringBuilder();
        value(sb, value, 0);
        return sb.append('\n').toString();
    }

    private static void value(StringBuilder sb, Object value, int depth) {
        switch (value) {
            case null -> sb.append("null");
            case String s -> string(sb, s);
            case Integer i -> sb.append(i);
            case Long l -> sb.append(l);
            case Boolean b -> sb.append(b);
            case Map<?, ?> map -> object(sb, map, depth);
            case List<?> list -> array(sb, list, depth);
            default -> throw new IllegalArgumentException("JSON으로 쓸 수 없는 값: " + value.getClass().getName());
        }
    }

    private static void object(StringBuilder sb, Map<?, ?> map, int depth) {
        if (map.isEmpty()) {
            sb.append("{}");
            return;
        }
        sb.append("{\n");
        int i = 0;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!(entry.getKey() instanceof String key)) {
                throw new IllegalArgumentException("JSON 객체 키는 문자열이어야 한다: " + entry.getKey());
            }
            indent(sb, depth + 1);
            string(sb, key);
            sb.append(": ");
            value(sb, entry.getValue(), depth + 1);
            sb.append(++i < map.size() ? ",\n" : "\n");
        }
        indent(sb, depth);
        sb.append('}');
    }

    private static void array(StringBuilder sb, List<?> list, int depth) {
        if (list.isEmpty()) {
            sb.append("[]");
            return;
        }
        sb.append("[\n");
        for (int i = 0; i < list.size(); i++) {
            indent(sb, depth + 1);
            value(sb, list.get(i), depth + 1);
            sb.append(i + 1 < list.size() ? ",\n" : "\n");
        }
        indent(sb, depth);
        sb.append(']');
    }

    /**
     * 문자열 이스케이프 (RFC 8259 7절): {@code "}·{@code \}와 제어 문자(U+0000~U+001F)만 바꾼다.
     * 한글 등 ASCII 밖 문자는 그대로 둔다 (파일은 UTF-8로 쓴다). '/'는 바꾸지 않는다.
     */
    static void string(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static void indent(StringBuilder sb, int depth) {
        sb.append(INDENT.repeat(depth));
    }
}
