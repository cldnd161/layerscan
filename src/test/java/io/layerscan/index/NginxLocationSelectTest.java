package io.layerscan.index;

import io.layerscan.index.NginxConfig.Selection;
import io.layerscan.index.NginxConfig.Server;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** nginx location 선택 순서 (=, 가장 긴 접두어, ^~, 정규식은 적힌 순서). */
class NginxLocationSelectTest {

    private static Server server(String body) {
        NginxConfig config = NginxConfParser.parseText("http { server {\n" + body + "\n} }", "nginx.conf");
        assertThat(config.error()).isNull();
        return config.servers().get(0);
    }

    private static String pick(Server server, String uri) {
        Selection selection = NginxConfig.select(server, uri);
        return selection.location() == null ? null : selection.location().head();
    }

    @Test
    void 정확히_일치하는_등호_location이_가장_먼저다() {
        Server server = server("""
                location / { }
                location ~ \\.zip$ { }
                location = /a.zip { }
                """);

        assertThat(pick(server, "/a.zip")).isEqualTo("location = /a.zip");
        assertThat(pick(server, "/b.zip")).isEqualTo("location ~ \\.zip$");
    }

    @Test
    void 접두어는_가장_긴_것을_고른다() {
        Server server = server("""
                location / { }
                location /static/ { }
                location /static/js/ { }
                """);

        assertThat(pick(server, "/static/js/app.js")).isEqualTo("location /static/js/");
        assertThat(pick(server, "/static/a.css")).isEqualTo("location /static/");
        assertThat(pick(server, "/other")).isEqualTo("location /");
    }

    @Test
    void 가장_긴_접두어가_캐럿_틸드면_정규식을_보지_않는다() {
        Server server = server("""
                location ~* \\.zip$ { deny all; }
                location ^~ /static/ { }
                """);

        assertThat(pick(server, "/static/a.zip")).isEqualTo("location ^~ /static/");
    }

    @Test
    void 정규식은_적힌_순서대로_처음_맞는_것() {
        Server server = server("""
                location ~ \\.(zip|gz)$ { }
                location ~ \\.zip$ { }
                """);

        assertThat(pick(server, "/a.zip")).isEqualTo("location ~ \\.(zip|gz)$");
    }

    @Test
    void 틸드_별표는_대소문자를_무시하고_틸드는_구분한다() {
        Server server = server("""
                location ~ \\.zip$ { }
                location ~* \\.bak$ { }
                """);

        assertThat(pick(server, "/A.ZIP")).isNull();
        assertThat(pick(server, "/A.BAK")).isEqualTo("location ~* \\.bak$");
    }

    @Test
    void 긴_접두어가_있어도_정규식이_맞으면_정규식이다_세트5_hardened_구조() {
        Server server = server("""
                location ~* \\.(zip|bak|sql|old|orig)$ { deny all; }
                location /static/ { root /usr/share/nginx/html; }
                """);

        assertThat(pick(server, "/static/backup_20240115.zip")).isEqualTo("location ~* \\.(zip|bak|sql|old|orig)$");
        assertThat(pick(server, "/static/js/app.js.gz")).isEqualTo("location /static/");
    }

    @Test
    void 순서상_먼저_검사할_정규식이_컴파일되지_않으면_판단_불가() {
        Server server = server("""
                location ~ [z-a] { }
                location ~ \\.zip$ { deny all; }
                location /static/ { }
                """);

        Selection selection = NginxConfig.select(server, "/static/a.zip");
        assertThat(selection.location()).isNull();
        assertThat(selection.undecidable().pattern()).isEqualTo("[z-a]");
        // ^~로 정규식 검사 전에 정해지면 판단 불가 정규식은 상관없다
        Server prefixFirst = server("""
                location ~ [z-a] { }
                location ^~ /static/ { }
                """);
        assertThat(pick(prefixFirst, "/static/a.zip")).isEqualTo("location ^~ /static/");
    }

    @Test
    void 맞는_location이_없으면_빈_선택() {
        Server server = server("location /static/ { }");

        Selection selection = NginxConfig.select(server, "/a.zip");
        assertThat(selection.location()).isNull();
        assertThat(selection.undecidable()).isNull();
    }
}
