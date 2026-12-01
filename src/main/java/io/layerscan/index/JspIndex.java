package io.layerscan.index;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * JSP 출력 지점 색인 (JDK만). --src 아래의 *.jsp, *.jspf를 읽는다.
 *
 * <p>출력 지점:</p>
 * <ul>
 *   <li>템플릿 텍스트(HTML 속성값·script 블록·HTML 주석 포함)에 그대로 있는 EL {@code ${...}}과
 *       스크립틀릿 출력 {@code <%= ... %>}</li>
 *   <li>{@code <c:out escapeXml="false">}의 value 속성 안 EL·식. escapeXml 값이 EL이면
 *       "이스케이프 여부를 정적으로 알 수 없음"({@link OutputPoint#dynamicEscape()})으로 표시한다</li>
 * </ul>
 *
 * <p>출력 지점이 아닌 것: 그 밖의 JSP 태그(접두어가 있는 태그, 예: c:out 기본값, c:if, c:url, jsp:include)의
 * 속성 안 EL, {@code ${fn:escapeXml(...)}}, JSP 주석, 지시자·선언·스크립틀릿, {@code \${}}.</p>
 *
 * <p>파일 전체를 글자 단위로 훑는다. 여러 줄 script 블록, 속성값 안의 JSP 태그
 * ({@code value="<c:out value='${x}'/>"}), JS 주석 안의 따옴표를 따라가야 하기 때문이다.</p>
 *
 * <p>한계:</p>
 * <ul>
 *   <li>script 블록은 {@code </script}가 나오면 끝난다 (JS 문자열 안이어도 - 브라우저 동작과 같다).</li>
 *   <li>src 속성이 있는 script 태그는 블록으로 보지 않는다 (브라우저가 내용을 실행하지 않음).</li>
 *   <li>c:out은 접두어 {@code c}일 때만 알아본다 (taglib 지시자의 접두어 매핑은 보지 않음).
 *       다른 태그 라이브러리의 같은 옵션(예: spring:message htmlEscape="false")은 다루지 않는다.</li>
 * </ul>
 */
public final class JspIndex {

    public enum Kind { EL, EXPRESSION }

    /**
     * 출력 지점 하나.
     *
     * @param column        1부터 세는 열. 한 줄에 출력이 여럿일 때 구분한다.
     * @param expression    EL 또는 Java 식의 안쪽 원문 (예: "param.title")
     * @param raw           원문 그대로 (예: "${param.title}")
     * @param detail        맥락 설명 (예: "<script> 블록(8행~) 안의 작은따옴표 문자열")
     * @param contextLine   맥락을 정한 위치의 줄 (script 시작 태그, 속성이 있는 태그). 본문이면 0.
     * @param dynamicEscape c:out의 escapeXml 값이 EL이라 이스케이프 여부를 정적으로 알 수 없으면 true
     */
    public record OutputPoint(String path, int line, int column, Kind kind, String expression, String raw,
                              OutputContext context, String detail, int contextLine, boolean dynamicEscape) {
    }

    private static final Pattern CUSTOM_TAG = Pattern.compile("</?([A-Za-z_][\\w.-]*:[A-Za-z_][\\w.-]*)");
    private static final Pattern HTML_TAG = Pattern.compile("</?([A-Za-z][A-Za-z0-9-]*)");
    private static final Pattern ESCAPE_XML = Pattern.compile("fn:escapeXml\\s*\\(.*\\)", Pattern.DOTALL);

    private final List<OutputPoint> points;
    private final int fileCount;

    public JspIndex(List<OutputPoint> points, int fileCount) {
        this.points = List.copyOf(points);
        this.fileCount = fileCount;
    }

    public static JspIndex empty() {
        return new JspIndex(List.of(), 0);
    }

    public static JspIndex scan(Path srcRoot) throws IOException {
        Path root = srcRoot.toAbsolutePath().normalize();
        List<Path> files;
        try (Stream<Path> walk = Files.walk(root)) {
            files = walk.filter(Files::isRegularFile)
                    .filter(p -> {
                        String name = p.getFileName().toString();
                        return name.endsWith(".jsp") || name.endsWith(".jspf");
                    })
                    .filter(p -> !RelativePaths.isUnderGit(RelativePaths.relative(root, p)))
                    .sorted()
                    .toList();
        }
        List<OutputPoint> points = new ArrayList<>();
        for (Path file : files) {
            points.addAll(parse(RelativePaths.relative(root, file), Files.readString(file, StandardCharsets.UTF_8)));
        }
        return new JspIndex(points, files.size());
    }

    /** JSP 한 개의 출력 지점. */
    public static List<OutputPoint> parse(String path, String text) {
        return new Scanner(path, text).run();
    }

    public List<OutputPoint> points() {
        return points;
    }

    public int fileCount() {
        return fileCount;
    }

    public List<OutputPoint> pointsAt(String path, int line) {
        return points.stream().filter(p -> p.path().equals(path) && p.line() == line).toList();
    }

    // ------------------------------------------------------------------ 훑기

    private static final class Scanner {
        private final String path;
        private final String text;
        private final int[] lineStarts;
        private final List<OutputPoint> out = new ArrayList<>();
        private int pos;

        private boolean inHtmlComment;
        // script 블록 상태
        private boolean inScript;
        private int scriptLine;
        private char jsQuote;          // 0이면 문자열 밖
        private boolean jsLineComment;
        private boolean jsBlockComment;

        Scanner(String path, String text) {
            this.path = path;
            this.text = text;
            List<Integer> starts = new ArrayList<>();
            starts.add(0);
            for (int i = 0; i < text.length(); i++) {
                if (text.charAt(i) == '\n') {
                    starts.add(i + 1);
                }
            }
            this.lineStarts = starts.stream().mapToInt(Integer::intValue).toArray();
        }

        List<OutputPoint> run() {
            while (pos < text.length()) {
                if (startsWith("<%--")) {
                    pos = after("--%>", pos + 4);
                } else if (startsWith("<%=")) {
                    pos = expression(pos, currentContext(), currentDetail(), currentContextLine(), false);
                } else if (startsWith("<%")) {
                    pos = after("%>", pos + 2);
                } else if (isEl(pos)) {
                    pos = el(pos, currentContext(), currentDetail(), currentContextLine(), false);
                } else if (startsWith("\\${")) {
                    pos += 3;
                } else if (isCustomTag(pos)) {
                    pos = customTag(pos, currentContext(), currentDetail(), currentContextLine());
                } else if (inHtmlComment) {
                    if (startsWith("-->")) {
                        inHtmlComment = false;
                        pos += 3;
                    } else {
                        pos++;
                    }
                } else if (inScript) {
                    if (startsWithIgnoreCase("</script")) {
                        inScript = false;
                        pos = htmlTag(pos);
                    } else {
                        stepScript();
                    }
                } else if (startsWith("<!--")) {
                    inHtmlComment = true;
                    pos += 4;
                } else if (startsWith("<!")) {
                    pos = after(">", pos + 2);
                } else if (isHtmlTag(pos)) {
                    pos = htmlTag(pos);
                } else {
                    pos++;
                }
            }
            return out;
        }

        // ---------------------------------------------------------- 현재 맥락

        private OutputContext currentContext() {
            if (inHtmlComment) {
                return OutputContext.HTML_COMMENT;
            }
            if (!inScript) {
                return OutputContext.HTML_BODY;
            }
            return jsQuote != 0 && !jsLineComment && !jsBlockComment
                    ? OutputContext.SCRIPT_STRING : OutputContext.SCRIPT_CODE;
        }

        private String currentDetail() {
            if (inHtmlComment) {
                return "HTML 주석 <!-- --> 안";
            }
            if (!inScript) {
                return "HTML 본문";
            }
            String block = "<script> 블록(" + scriptLine + "행~) 안의 ";
            if (currentContext() == OutputContext.SCRIPT_STRING) {
                return block + (jsQuote == '\'' ? "작은따옴표" : jsQuote == '"' ? "큰따옴표" : "템플릿") + " 문자열";
            }
            return block + (jsLineComment || jsBlockComment ? "JS 주석" : "JS 코드");
        }

        private int currentContextLine() {
            return inScript && !inHtmlComment ? scriptLine : 0;
        }

        // ---------------------------------------------------------- script 블록

        private void stepScript() {
            char c = text.charAt(pos);
            if (jsLineComment) {
                if (c == '\n') {
                    jsLineComment = false;
                }
            } else if (jsBlockComment) {
                if (startsWith("*/")) {
                    jsBlockComment = false;
                    pos++;
                }
            } else if (jsQuote != 0) {
                if (c == '\\') {
                    pos++;
                } else if (c == jsQuote || (c == '\n' && jsQuote != '`')) {
                    jsQuote = 0;
                }
            } else if (startsWith("//")) {
                jsLineComment = true;
                pos++;
            } else if (startsWith("/*")) {
                jsBlockComment = true;
                pos++;
            } else if (c == '\'' || c == '"' || c == '`') {
                jsQuote = c;
            }
            pos++;
        }

        // ---------------------------------------------------------- HTML 태그

        /** HTML 태그 하나를 읽는다. 속성값 안의 EL·식은 속성 맥락으로 기록한다. 끝난 다음 위치를 돌려준다. */
        private int htmlTag(int start) {
            Matcher m = HTML_TAG.matcher(text).region(start, text.length());
            if (!m.lookingAt()) {
                return start + 1;
            }
            boolean closing = text.charAt(start + 1) == '/';
            String tag = m.group(1).toLowerCase(Locale.ROOT);
            int tagLine = lineOf(start);
            String inTag = "<" + tag + "> 태그 안";
            int i = m.end();
            Set<String> attrs = new HashSet<>();
            boolean selfClosing = false;
            while (i < text.length()) {
                char c = text.charAt(i);
                if (c == '>') {
                    i++;
                    break;
                }
                if (text.startsWith("/>", i)) {
                    selfClosing = true;
                    i += 2;
                    break;
                }
                if (Character.isWhitespace(c)) {
                    i++;
                    continue;
                }
                if (isEl(i)) {
                    i = el(i, OutputContext.HTML_ATTR, inTag, tagLine, false);
                    continue;
                }
                if (text.startsWith("<%=", i)) {
                    i = expression(i, OutputContext.HTML_ATTR, inTag, tagLine, false);
                    continue;
                }
                if (text.startsWith("<%", i)) {
                    i = after("%>", i + 2);
                    continue;
                }
                if (isCustomTag(i)) {
                    i = customTag(i, OutputContext.HTML_ATTR, inTag, tagLine);
                    continue;
                }
                // 속성 이름
                int nameStart = i;
                while (i < text.length() && !Character.isWhitespace(text.charAt(i))
                        && "=>/".indexOf(text.charAt(i)) < 0 && !text.startsWith("${", i)) {
                    i++;
                }
                if (i == nameStart) {
                    i++;
                    continue;
                }
                String name = text.substring(nameStart, i).toLowerCase(Locale.ROOT);
                attrs.add(name);
                int j = skipSpaces(i);
                if (j >= text.length() || text.charAt(j) != '=') {
                    continue;
                }
                i = attributeValue(skipSpaces(j + 1), tag, name, tagLine);
            }
            if (!closing && tag.equals("script") && !selfClosing && !attrs.contains("src")) {
                inScript = true;
                scriptLine = tagLine;
                jsQuote = 0;
                jsLineComment = false;
                jsBlockComment = false;
            }
            return i;
        }

        private int attributeValue(int i, String tag, String name, int tagLine) {
            OutputContext context = isUrlOrEvent(name) ? OutputContext.URL_OR_EVENT_ATTR : OutputContext.HTML_ATTR;
            String detail = "<" + tag + "> 태그의 " + name + " 속성값";
            char quote = i < text.length() && (text.charAt(i) == '"' || text.charAt(i) == '\'') ? text.charAt(i) : 0;
            if (quote != 0) {
                i++;
            }
            while (i < text.length()) {
                char c = text.charAt(i);
                if (quote != 0 ? c == quote : (Character.isWhitespace(c) || c == '>')) {
                    return quote != 0 ? i + 1 : i;
                }
                if (isEl(i)) {
                    i = el(i, context, detail, tagLine, false);
                } else if (text.startsWith("\\${", i)) {
                    i += 3;
                } else if (text.startsWith("<%=", i)) {
                    i = expression(i, context, detail, tagLine, false);
                } else if (text.startsWith("<%", i)) {
                    i = after("%>", i + 2);
                } else if (isCustomTag(i)) {
                    i = customTag(i, context, detail, tagLine);
                } else {
                    i++;
                }
            }
            return i;
        }

        private static boolean isUrlOrEvent(String attribute) {
            return attribute.equals("href") || attribute.equals("src") || attribute.equals("action")
                    || attribute.startsWith("on");
        }

        // ---------------------------------------------------------- JSP 태그

        private boolean isCustomTag(int at) {
            return text.charAt(at) == '<' && CUSTOM_TAG.matcher(text).region(at, text.length()).lookingAt();
        }

        private boolean isHtmlTag(int at) {
            return text.charAt(at) == '<' && HTML_TAG.matcher(text).region(at, text.length()).lookingAt();
        }

        /** 따옴표 속성값 하나. start·end는 따옴표 안쪽 범위다. */
        private record TagAttribute(String value, int start, int end) {
        }

        /**
         * JSP 태그(c:out 등) 하나를 읽는다. 속성 안의 EL·식은 태그가 처리하므로 기본적으로 출력 지점이 아니다.
         * 예외: c:out의 escapeXml이 false이거나 EL이면 value 속성 안의 EL·식을 출력 지점으로 기록한다.
         * 맥락은 태그가 놓인 위치(본문·script·속성값)다.
         */
        private int customTag(int start, OutputContext context, String detail, int contextLine) {
            Matcher m = CUSTOM_TAG.matcher(text).region(start, text.length());
            m.lookingAt();
            boolean closing = text.charAt(start + 1) == '/';
            String tag = m.group(1);
            Map<String, TagAttribute> attributes = new HashMap<>();
            int i = m.end();
            while (i < text.length()) {
                i = skipSpaces(i);
                if (i >= text.length() || text.charAt(i) == '>') {
                    i++;
                    break;
                }
                if (text.startsWith("/>", i)) {
                    i += 2;
                    break;
                }
                if (text.startsWith("<%", i)) {
                    i = after("%>", i + 2);
                    continue;
                }
                int nameStart = i;
                while (i < text.length() && !Character.isWhitespace(text.charAt(i))
                        && "=>/\"'".indexOf(text.charAt(i)) < 0) {
                    i++;
                }
                if (i == nameStart) {
                    i++;
                    continue;
                }
                String name = text.substring(nameStart, i);
                int j = skipSpaces(i);
                if (j >= text.length() || text.charAt(j) != '=') {
                    continue;
                }
                j = skipSpaces(j + 1);
                if (j >= text.length() || (text.charAt(j) != '"' && text.charAt(j) != '\'')) {
                    i = j;
                    continue;
                }
                char quote = text.charAt(j);
                int valueStart = j + 1;
                int k = valueStart;
                while (k < text.length() && text.charAt(k) != quote) {
                    k = text.startsWith("<%", k) ? after("%>", k + 2) : k + 1;
                }
                int valueEnd = Math.min(k, text.length());
                attributes.put(name, new TagAttribute(text.substring(valueStart, valueEnd), valueStart, valueEnd));
                i = Math.min(k + 1, text.length());
            }

            TagAttribute escape = attributes.get("escapeXml");
            TagAttribute value = attributes.get("value");
            if (!closing && tag.equals("c:out") && escape != null && value != null) {
                String escapeValue = escape.value().trim();
                boolean dynamic = escapeValue.contains("${") || escapeValue.contains("<%=");
                if (dynamic || escapeValue.equalsIgnoreCase("false")) {
                    String coutDetail = (detail.equals(context.label()) ? "" : detail + ", ")
                            + "c:out escapeXml=\"" + escapeValue + "\"";
                    outputsIn(value.start(), value.end(), context, coutDetail, contextLine, dynamic);
                }
            }
            return i;
        }

        /** 범위 안의 EL·식을 출력 지점으로 기록한다 (c:out value 속성용). */
        private void outputsIn(int from, int to, OutputContext context, String detail, int contextLine,
                               boolean dynamic) {
            int i = from;
            while (i < to) {
                if (isEl(i)) {
                    i = el(i, context, detail, contextLine, dynamic);
                } else if (text.startsWith("<%=", i)) {
                    i = expression(i, context, detail, contextLine, dynamic);
                } else {
                    i++;
                }
            }
        }

        // ---------------------------------------------------------- EL·식

        private boolean isEl(int at) {
            return text.startsWith("${", at) && (at == 0 || text.charAt(at - 1) != '\\');
        }

        private int el(int start, OutputContext context, String detail, int contextLine, boolean dynamic) {
            int end = elEnd(start + 2);
            String expression = text.substring(start + 2, Math.min(end, text.length())).trim();
            if (!ESCAPE_XML.matcher(expression).matches()) {
                add(start, Kind.EL, expression, text.substring(start, Math.min(end + 1, text.length())),
                        context, detail, contextLine, dynamic);
            }
            return Math.min(end + 1, text.length());
        }

        /** EL의 닫는 중괄호 위치. EL 안의 따옴표와 중첩 중괄호를 건너뛴다. */
        private int elEnd(int from) {
            int depth = 0;
            char quote = 0;
            for (int i = from; i < text.length(); i++) {
                char c = text.charAt(i);
                if (quote != 0) {
                    if (c == '\\') {
                        i++;
                    } else if (c == quote) {
                        quote = 0;
                    }
                } else if (c == '\'' || c == '"') {
                    quote = c;
                } else if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    if (depth == 0) {
                        return i;
                    }
                    depth--;
                }
            }
            return text.length();
        }

        private int expression(int start, OutputContext context, String detail, int contextLine, boolean dynamic) {
            int close = text.indexOf("%>", start + 3);
            int end = close < 0 ? text.length() : close;
            add(start, Kind.EXPRESSION, text.substring(start + 3, end).trim(),
                    text.substring(start, Math.min(end + 2, text.length())), context, detail, contextLine, dynamic);
            return Math.min(end + 2, text.length());
        }

        private void add(int at, Kind kind, String expression, String raw, OutputContext context, String detail,
                         int contextLine, boolean dynamic) {
            int line = lineOf(at);
            out.add(new OutputPoint(path, line, at - lineStarts[line - 1] + 1, kind, expression, raw,
                    context, detail, contextLine, dynamic));
        }

        // ---------------------------------------------------------- 공통

        private boolean startsWith(String s) {
            return text.startsWith(s, pos);
        }

        private boolean startsWithIgnoreCase(String s) {
            return text.regionMatches(true, pos, s, 0, s.length());
        }

        private int after(String token, int from) {
            int index = text.indexOf(token, from);
            return index < 0 ? text.length() : index + token.length();
        }

        private int skipSpaces(int i) {
            while (i < text.length() && Character.isWhitespace(text.charAt(i))) {
                i++;
            }
            return i;
        }

        private int lineOf(int at) {
            int lo = 0;
            int hi = lineStarts.length - 1;
            while (lo < hi) {
                int mid = (lo + hi + 1) >>> 1;
                if (lineStarts[mid] <= at) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            return lo + 1;
        }
    }
}
