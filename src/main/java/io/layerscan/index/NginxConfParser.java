package io.layerscan.index;

import io.layerscan.index.NginxConfig.Directive;
import io.layerscan.index.NginxConfig.Location;
import io.layerscan.index.NginxConfig.Server;

import java.io.IOException;
import java.nio.charset.MalformedInputException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * nginx 설정 파일을 토큰 단위로 읽는다 (JDK만 사용).
 *
 * <p>토큰: 단어, {@code ;}, {@code {}, {@code }}. 작은·큰따옴표 문자열과 {@code #} 주석(단어 시작 위치에서만)을 처리한다.
 * 백슬래시는 nginx와 같이 {@code \"} {@code \'} {@code \\}만 벗기고 나머지({@code \.} 등)는 그대로 둔다.
 * 지시어마다 첫 단어의 줄 번호를 남긴다.</p>
 */
public final class NginxConfParser {

    private NginxConfParser() {
    }

    /** 파싱 오류. 줄 번호를 메시지에 담는다. */
    static final class ParseException extends Exception {
        private static final long serialVersionUID = 1L;

        ParseException(int line, String message) {
            super(line + "행: " + message);
        }
    }

    /**
     * 파일을 읽는다. 읽기·파싱에 실패하면 예외 대신 {@link NginxConfig#failed}를 돌려준다
     * (설정을 못 읽은 것은 "차단 없음"이 아니라 "확인 못 함"이다).
     *
     * @param display 경고·근거에 쓸 경로
     */
    public static NginxConfig parse(Path file, String display) {
        String text;
        try {
            text = read(file);
        } catch (IOException e) {
            return NginxConfig.failed(display, "파일을 읽지 못함: " + e.getMessage());
        }
        try {
            return build(display, parseDirectives(text));
        } catch (ParseException e) {
            return NginxConfig.failed(display, e.getMessage());
        }
    }

    /** 문자열로 받은 설정을 읽는다 (테스트용). 실패하면 {@link NginxConfig#failed}. */
    public static NginxConfig parseText(String text, String display) {
        try {
            return build(display, parseDirectives(text));
        } catch (ParseException e) {
            return NginxConfig.failed(display, e.getMessage());
        }
    }

    private static String read(Path file) throws IOException {
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (MalformedInputException e) {
            return Files.readString(file, StandardCharsets.ISO_8859_1);
        }
    }

    // ------------------------------------------------------------------ 토큰

    enum Kind { WORD, SEMI, OPEN, CLOSE }

    record Token(Kind kind, String text, int line) {
    }

    static List<Token> tokenize(String text) throws ParseException {
        List<Token> tokens = new ArrayList<>();
        int line = 1;
        int i = 0;
        int n = text.length();
        while (i < n) {
            char c = text.charAt(i);
            if (c == '\n') {
                line++;
                i++;
            } else if (Character.isWhitespace(c)) {
                i++;
            } else if (c == '#') {
                while (i < n && text.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == ';') {
                tokens.add(new Token(Kind.SEMI, ";", line));
                i++;
            } else if (c == '{') {
                tokens.add(new Token(Kind.OPEN, "{", line));
                i++;
            } else if (c == '}') {
                tokens.add(new Token(Kind.CLOSE, "}", line));
                i++;
            } else if (c == '"' || c == '\'') {
                int start = line;
                StringBuilder sb = new StringBuilder();
                i++;
                boolean closed = false;
                while (i < n) {
                    char d = text.charAt(i);
                    if (d == '\\' && i + 1 < n) {
                        appendEscape(sb, text.charAt(i + 1));
                        if (text.charAt(i + 1) == '\n') {
                            line++;
                        }
                        i += 2;
                        continue;
                    }
                    if (d == c) {
                        closed = true;
                        i++;
                        break;
                    }
                    if (d == '\n') {
                        line++;
                    }
                    sb.append(d);
                    i++;
                }
                if (!closed) {
                    throw new ParseException(start, "따옴표가 닫히지 않음");
                }
                tokens.add(new Token(Kind.WORD, sb.toString(), start));
            } else {
                StringBuilder sb = new StringBuilder();
                boolean inVariable = false;
                while (i < n) {
                    char d = text.charAt(i);
                    if (d == '\\' && i + 1 < n) {
                        appendEscape(sb, text.charAt(i + 1));
                        i += 2;
                        continue;
                    }
                    // ${name} 형태 변수의 중괄호는 블록이 아니다
                    if (d == '{' && sb.length() > 0 && sb.charAt(sb.length() - 1) == '$') {
                        inVariable = true;
                    } else if (d == '}' && inVariable) {
                        inVariable = false;
                    } else if (Character.isWhitespace(d) || d == ';' || d == '{' || d == '}') {
                        break;
                    }
                    sb.append(d);
                    i++;
                }
                tokens.add(new Token(Kind.WORD, sb.toString(), line));
            }
        }
        return tokens;
    }

    /** nginx와 같은 백슬래시 처리: 따옴표·백슬래시·t·r·n만 바꾸고 나머지는 백슬래시를 남긴다. */
    private static void appendEscape(StringBuilder sb, char next) {
        switch (next) {
            case '"', '\'', '\\' -> sb.append(next);
            case 't' -> sb.append('\t');
            case 'r' -> sb.append('\r');
            case 'n' -> sb.append('\n');
            default -> sb.append('\\').append(next);
        }
    }

    // ------------------------------------------------------------------ 지시어 트리

    static List<Directive> parseDirectives(String text) throws ParseException {
        List<Token> tokens = tokenize(text);
        int[] position = {0};
        List<Directive> top = parseBlock(tokens, position, false, 0);
        return top;
    }

    private static List<Directive> parseBlock(List<Token> tokens, int[] position, boolean nested, int openLine)
            throws ParseException {
        List<Directive> directives = new ArrayList<>();
        List<Token> words = new ArrayList<>();
        while (position[0] < tokens.size()) {
            Token token = tokens.get(position[0]++);
            switch (token.kind()) {
                case WORD -> words.add(token);
                case SEMI -> {
                    if (words.isEmpty()) {
                        throw new ParseException(token.line(), "지시어 없이 ';'가 나옴");
                    }
                    directives.add(directive(words, null));
                    words = new ArrayList<>();
                }
                case OPEN -> {
                    if (words.isEmpty()) {
                        throw new ParseException(token.line(), "지시어 없이 '{'가 나옴");
                    }
                    List<Token> head = words;
                    List<Directive> children = parseBlock(tokens, position, true, token.line());
                    directives.add(directive(head, children));
                    words = new ArrayList<>();
                }
                case CLOSE -> {
                    if (!words.isEmpty()) {
                        throw new ParseException(words.get(0).line(), words.get(0).text() + " 지시어에 ';'가 없음");
                    }
                    if (!nested) {
                        throw new ParseException(token.line(), "여는 '{' 없이 '}'가 나옴");
                    }
                    return directives;
                }
            }
        }
        if (!words.isEmpty()) {
            throw new ParseException(words.get(0).line(), words.get(0).text() + " 지시어에 ';'가 없음");
        }
        if (nested) {
            throw new ParseException(openLine, "'{' 블록이 닫히지 않음");
        }
        return directives;
    }

    private static Directive directive(List<Token> words, List<Directive> children) {
        List<String> args = new ArrayList<>();
        for (int k = 1; k < words.size(); k++) {
            args.add(words.get(k).text());
        }
        return new Directive(words.get(0).text(), args, words.get(0).line(), children);
    }

    // ------------------------------------------------------------------ 설정 모델

    static NginxConfig build(String display, List<Directive> top) throws ParseException {
        List<Directive> http = new ArrayList<>();
        List<Server> servers = new ArrayList<>();
        List<Directive> includes = new ArrayList<>();
        collectIncludes(top, includes);
        for (Directive directive : top) {
            if (!directive.name().equals("http") || !directive.isBlock()) {
                continue;
            }
            for (Directive child : directive.children()) {
                if (child.name().equals("server") && child.isBlock()) {
                    servers.add(server(child));
                } else if (!child.isBlock()) {
                    http.add(child);
                }
            }
        }
        return new NginxConfig(display, http, servers, includes, null);
    }

    private static void collectIncludes(List<Directive> directives, List<Directive> out) {
        for (Directive directive : directives) {
            if (directive.name().equals("include") && directive.arg(0) != null
                    && !directive.arg(0).endsWith("mime.types")) {
                out.add(directive);
            }
            if (directive.isBlock()) {
                collectIncludes(directive.children(), out);
            }
        }
    }

    private static Server server(Directive block) throws ParseException {
        List<Directive> simple = new ArrayList<>();
        List<Location> locations = new ArrayList<>();
        for (Directive child : block.children()) {
            if (child.name().equals("location") && child.isBlock()) {
                locations.add(location(child));
            } else if (!child.isBlock()) {
                simple.add(child);
            }
        }
        return new Server(block.line(), simple, locations);
    }

    private static Location location(Directive block) throws ParseException {
        String modifier;
        String pattern;
        if (block.args().size() == 2) {
            modifier = block.arg(0);
            pattern = block.arg(1);
            if (!List.of("=", "^~", "~", "~*").contains(modifier)) {
                throw new ParseException(block.line(), "알 수 없는 location 수식어 " + modifier);
            }
        } else if (block.args().size() == 1) {
            String name = block.arg(0);
            if (name.startsWith("=")) {
                modifier = "=";
                pattern = name.substring(1);
            } else if (name.startsWith("^~")) {
                modifier = "^~";
                pattern = name.substring(2);
            } else if (name.startsWith("~*")) {
                modifier = "~*";
                pattern = name.substring(2);
            } else if (name.startsWith("~")) {
                modifier = "~";
                pattern = name.substring(1);
            } else if (name.startsWith("@")) {
                modifier = "@";
                pattern = name;
            } else {
                modifier = "";
                pattern = name;
            }
        } else {
            throw new ParseException(block.line(), "location 인자 수가 맞지 않음");
        }

        List<Directive> simple = new ArrayList<>();
        boolean nested = false;
        for (Directive child : block.children()) {
            if (child.isBlock()) {
                nested = true;
            } else {
                simple.add(child);
            }
        }

        Pattern regex = null;
        String regexError = null;
        if (modifier.equals("~") || modifier.equals("~*")) {
            try {
                regex = Pattern.compile(pattern, modifier.equals("~*") ? Pattern.CASE_INSENSITIVE : 0);
            } catch (PatternSyntaxException e) {
                regexError = e.getDescription();
            }
        }
        return new Location(modifier, pattern, block.line(), simple, nested, regex, regexError);
    }
}
