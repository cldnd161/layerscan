package io.layerscan.index;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * nginx 설정에서 정적 파일 서빙 판단에 필요한 부분: {@code http} > {@code server} > {@code location}.
 *
 * <p>location 선택은 nginx {@code location} 지시어 문서의 순서를 따른다 ({@link #select}).
 * 읽지 않는 것(알려진 한계): {@code include}한 파일, 중첩 location, {@code if}·{@code try_files}·{@code map}·변수.
 * 이런 것이 있으면 판단을 약하게 하거나 "알 수 없음"으로 두도록 정보만 남긴다.</p>
 *
 * @param path       경고·근거에 쓸 설정 파일 경로 (표시용)
 * @param http       {@code http} 블록의 단순 지시어 (블록이 여러 개면 이어 붙임)
 * @param servers    {@code http} 안의 {@code server} 블록, 적힌 순서
 * @param includes   {@code mime.types}가 아닌 {@code include} 지시어 (읽지 않음)
 * @param error      읽기·파싱에 실패했으면 이유, 아니면 null
 */
public record NginxConfig(String path, List<Directive> http, List<Server> servers, List<Directive> includes,
                          String error) {

    public NginxConfig {
        http = List.copyOf(http);
        servers = List.copyOf(servers);
        includes = List.copyOf(includes);
    }

    /** 읽지 못한 설정. */
    public static NginxConfig failed(String path, String error) {
        return new NginxConfig(path, List.of(), List.of(), List.of(), error);
    }

    /** 표시용 파일 이름 (경로의 마지막 부분). */
    public String fileName() {
        int slash = path.lastIndexOf('/');
        return slash < 0 ? path : path.substring(slash + 1);
    }

    /**
     * 지시어 하나. 블록 지시어면 children이 있고, 단순 지시어면 null이다.
     *
     * @param args 인자 (따옴표는 벗긴 값)
     */
    public record Directive(String name, List<String> args, int line, List<Directive> children) {

        public Directive {
            args = List.copyOf(args);
            children = children == null ? null : List.copyOf(children);
        }

        public boolean isBlock() {
            return children != null;
        }

        public String arg(int index) {
            return index < args.size() ? args.get(index) : null;
        }

        /** 사람이 읽을 형태. 예: "deny all;" */
        public String text() {
            return args.isEmpty() ? name + ";" : name + " " + String.join(" ", args) + ";";
        }
    }

    /** {@code server} 블록. directives는 단순 지시어만, location은 따로 모은다. */
    public record Server(int line, List<Directive> directives, List<Location> locations) {

        public Server {
            directives = List.copyOf(directives);
            locations = List.copyOf(locations);
        }
    }

    /**
     * {@code location} 블록.
     *
     * @param modifier    "", "=", "^~", "~", "~*", "@"(이름 있는 location)
     * @param directives  안의 단순 지시어
     * @param nestedBlock 안에 블록(location·if·limit_except 등)이 있으면 true (읽지 않음)
     * @param regex       정규식 location이면 컴파일한 패턴, 실패했거나 정규식이 아니면 null
     * @param regexError  정규식 컴파일 실패 이유, 아니면 null
     */
    public record Location(String modifier, String pattern, int line, List<Directive> directives,
                           boolean nestedBlock, Pattern regex, String regexError) {

        public Location {
            directives = List.copyOf(directives);
        }

        public boolean isRegex() {
            return modifier.equals("~") || modifier.equals("~*");
        }

        public boolean isPrefix() {
            return modifier.isEmpty() || modifier.equals("^~");
        }

        /** 예: "location ~* \.(zip|bak)$" */
        public String head() {
            return "location " + (modifier.isEmpty() ? "" : modifier + " ") + pattern;
        }

        public Optional<Directive> first(String name) {
            return directives.stream().filter(d -> d.name().equals(name)).findFirst();
        }

        public List<Directive> all(String name) {
            return directives.stream().filter(d -> d.name().equals(name)).toList();
        }
    }

    /**
     * 요청 URI에 쓰일 location. 셋 중 하나:
     * location이 있음 / 순서상 먼저 검사해야 할 정규식을 해석하지 못함(undecidable) / 맞는 location 없음(둘 다 null).
     */
    public record Selection(Location location, Location undecidable) {
    }

    /**
     * nginx location 선택 순서.
     * <ol>
     *   <li>{@code =} 정확히 일치하면 그것</li>
     *   <li>접두어 location 중 가장 긴 것을 기억. 그것이 {@code ^~}면 그것</li>
     *   <li>정규식 location({@code ~}, {@code ~*})을 적힌 순서대로 검사해 처음 맞는 것</li>
     *   <li>없으면 2의 가장 긴 접두어</li>
     * </ol>
     * 정규식은 nginx처럼 URI 안 어디에서든 맞으면 맞는 것으로 본다 ({@link java.util.regex.Matcher#find()}).
     */
    public static Selection select(Server server, String uri) {
        for (Location location : server.locations()) {
            if (location.modifier().equals("=") && location.pattern().equals(uri)) {
                return new Selection(location, null);
            }
        }
        Location longest = null;
        for (Location location : server.locations()) {
            if (location.isPrefix() && uri.startsWith(location.pattern())
                    && (longest == null || location.pattern().length() > longest.pattern().length())) {
                longest = location;
            }
        }
        if (longest != null && longest.modifier().equals("^~")) {
            return new Selection(longest, null);
        }
        for (Location location : server.locations()) {
            if (!location.isRegex()) {
                continue;
            }
            if (location.regex() == null) {
                return new Selection(null, location);
            }
            if (location.regex().matcher(uri).find()) {
                return new Selection(location, null);
            }
        }
        return new Selection(longest, null);
    }

    /**
     * 지시어의 적용 값: location → server → http 순으로 처음 나오는 것 (nginx 상속 규칙).
     * location이 null이면 server부터 본다.
     */
    public Optional<Directive> effective(String name, Server server, Location location) {
        List<List<Directive>> levels = new ArrayList<>();
        if (location != null) {
            levels.add(location.directives());
        }
        levels.add(server.directives());
        levels.add(http);
        for (List<Directive> level : levels) {
            for (Directive directive : level) {
                if (directive.name().equals(name)) {
                    return Optional.of(directive);
                }
            }
        }
        return Optional.empty();
    }

    /**
     * 접근 제어(allow·deny)의 결과가 "모두 차단"인가. allow·deny는 한 단계에 하나라도 있으면 그 단계 것만 쓴다 (상속 규칙).
     * 규칙을 적힌 순서대로 보고, 대상이 {@code all}인 첫 규칙이 deny면 차단이다 (특정 IP 규칙은 외부 사용자 기준으로 건너뜀).
     *
     * @return 차단을 정한 {@code deny all} 지시어, 차단이 아니면 빈 값
     */
    public Optional<Directive> denyAll(Server server, Location location) {
        List<List<Directive>> levels = new ArrayList<>();
        if (location != null) {
            levels.add(location.directives());
        }
        levels.add(server.directives());
        levels.add(http);
        for (List<Directive> level : levels) {
            List<Directive> rules = level.stream()
                    .filter(d -> d.name().equals("allow") || d.name().equals("deny")).toList();
            if (rules.isEmpty()) {
                continue;
            }
            for (Directive rule : rules) {
                if ("all".equals(rule.arg(0))) {
                    return rule.name().equals("deny") ? Optional.of(rule) : Optional.empty();
                }
            }
            return Optional.empty();
        }
        return Optional.empty();
    }
}
