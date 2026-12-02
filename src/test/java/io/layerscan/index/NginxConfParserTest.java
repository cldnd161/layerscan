package io.layerscan.index;

import io.layerscan.index.NginxConfig.Directive;
import io.layerscan.index.NginxConfig.Location;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** nginx 설정 토큰·지시어·줄 번호 (JDK만). */
class NginxConfParserTest {

    private static NginxConfig parse(String text) {
        return NginxConfParser.parseText(text, "conf/nginx.conf");
    }

    @Test
    void 따옴표_주석_여러_줄_지시어를_읽고_지시어마다_줄_번호를_남긴다() {
        NginxConfig config = parse("""
                # 맨 위 주석
                http {
                    gzip_static on;   # 줄 끝 주석
                    server {
                        listen 80;
                        location /static/ {
                            root "/usr/share/nginx/html";
                        }
                        location /api/ {
                            proxy_pass
                                http://app:8080/;
                        }
                    }
                }
                """);

        assertThat(config.error()).isNull();
        assertThat(config.http()).extracting(Directive::name, Directive::line)
                .containsExactly(org.assertj.core.api.Assertions.tuple("gzip_static", 3));
        assertThat(config.servers()).hasSize(1);
        assertThat(config.servers().get(0).line()).isEqualTo(4);
        List<Location> locations = config.servers().get(0).locations();
        assertThat(locations).extracting(Location::pattern, Location::line)
                .containsExactly(org.assertj.core.api.Assertions.tuple("/static/", 6),
                        org.assertj.core.api.Assertions.tuple("/api/", 9));
        assertThat(locations.get(0).first("root").orElseThrow().args()).containsExactly("/usr/share/nginx/html");
        // 여러 줄에 걸친 지시어는 첫 단어의 줄
        Directive proxy = locations.get(1).first("proxy_pass").orElseThrow();
        assertThat(proxy.line()).isEqualTo(10);
        assertThat(proxy.args()).containsExactly("http://app:8080/");
    }

    @Test
    void 주석_안의_location은_지시어가_아니다() {
        NginxConfig config = parse("""
                http {
                    server {
                        # location ~* \\.(zip)$ { deny all; }
                        location /static/ { root /srv; }
                    }
                }
                """);

        assertThat(config.servers().get(0).locations()).extracting(Location::pattern).containsExactly("/static/");
    }

    @Test
    void 문자열_안의_세미콜론과_중괄호는_구분자가_아니다() {
        NginxConfig config = parse("""
                http {
                    server {
                        location = /x { return 403 "a; b { c }"; }
                        location /y { root /srv; }
                    }
                }
                """);

        Location exact = config.servers().get(0).locations().get(0);
        assertThat(exact.modifier()).isEqualTo("=");
        assertThat(exact.first("return").orElseThrow().args()).containsExactly("403", "a; b { c }");
        assertThat(config.servers().get(0).locations()).hasSize(2);
    }

    @Test
    void 정규식의_백슬래시와_변수의_중괄호는_그대로_둔다() {
        NginxConfig config = parse("""
                http {
                    server {
                        location ~* \\.(zip|bak)$ { deny all; }
                        location /v { return 301 https://${host}$request_uri; }
                    }
                }
                """);

        Location regex = config.servers().get(0).locations().get(0);
        assertThat(regex.modifier()).isEqualTo("~*");
        assertThat(regex.pattern()).isEqualTo("\\.(zip|bak)$");
        assertThat(regex.regex()).isNotNull();
        assertThat(config.servers().get(0).locations().get(1).first("return").orElseThrow().arg(1))
                .isEqualTo("https://${host}$request_uri");
    }

    @Test
    void 붙여_쓴_수식어와_이름_있는_location을_나눈다() {
        NginxConfig config = parse("""
                http { server {
                    location =/exact { }
                    location ^~/images/ { }
                    location ~\\.php$ { }
                    location @fallback { }
                } }
                """);

        assertThat(config.servers().get(0).locations()).extracting(Location::modifier, Location::pattern)
                .containsExactly(org.assertj.core.api.Assertions.tuple("=", "/exact"),
                        org.assertj.core.api.Assertions.tuple("^~", "/images/"),
                        org.assertj.core.api.Assertions.tuple("~", "\\.php$"),
                        org.assertj.core.api.Assertions.tuple("@", "@fallback"));
    }

    @Test
    void mime_types가_아닌_include와_중첩_블록과_컴파일_안_되는_정규식을_기록한다() {
        NginxConfig config = parse("""
                http {
                    include /etc/nginx/mime.types;
                    include conf.d/*.conf;
                    server {
                        location /a/ { location /a/b/ { } }
                        location ~ [z-a] { }
                    }
                }
                """);

        assertThat(config.includes()).extracting(d -> d.arg(0)).containsExactly("conf.d/*.conf");
        assertThat(config.servers().get(0).locations().get(0).nestedBlock()).isTrue();
        Location bad = config.servers().get(0).locations().get(1);
        assertThat(bad.regex()).isNull();
        assertThat(bad.regexError()).isNotBlank();
    }

    @Test
    void 괄호가_맞지_않거나_세미콜론이_빠지면_실패로_돌려준다() {
        assertThat(parse("http { server { listen 80 } }").error()).contains("1행").contains("listen");
        assertThat(parse("http {\n server {\n").error()).contains("닫히지 않음");
        assertThat(parse("}").error()).contains("'}'");
        assertThat(parse("http { root \"/x; }").error()).contains("따옴표");
    }

    @Test
    void 없는_파일은_예외_대신_실패한_설정이다() {
        NginxConfig config = NginxConfParser.parse(Path.of("no-such-dir/nginx.conf"), "no-such-dir/nginx.conf");

        assertThat(config.error()).startsWith("파일을 읽지 못함");
        assertThat(config.servers()).isEmpty();
    }

    @Test
    void 샘플_hardened_설정을_읽는다() {
        Path file = Path.of("samples/vuln-groupware/deploy/hardened/nginx.conf");
        NginxConfig config = NginxConfParser.parse(file, "deploy/hardened/nginx.conf");

        assertThat(config.error()).isNull();
        assertThat(config.includes()).isEmpty();      // mime.types만 있음
        assertThat(config.servers()).hasSize(1);
        assertThat(config.servers().get(0).locations()).extracting(Location::head).containsExactly(
                "location ~* \\.(zip|bak|sql|old|orig)$", "location /static/", "location /groupware/");
        assertThat(config.fileName()).isEqualTo("nginx.conf");
    }
}
