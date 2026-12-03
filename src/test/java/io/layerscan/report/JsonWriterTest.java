package io.layerscan.report;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** SARIF용 JSON 작성기: 이스케이프와 고정된 모양. */
class JsonWriterTest {

    private static String str(String s) {
        StringBuilder sb = new StringBuilder();
        JsonWriter.string(sb, s);
        return sb.toString();
    }

    @Test
    void 따옴표_역슬래시_줄바꿈_탭_제어문자를_이스케이프한다() {
        assertThat(str("a\"b")).isEqualTo("\"a\\\"b\"");
        assertThat(str("a\\b")).isEqualTo("\"a\\\\b\"");
        assertThat(str("a\nb\r\tc")).isEqualTo("\"a\\nb\\r\\tc\"");
        assertThat(str("a\u0001b\u001fc")).isEqualTo("\"a\\u0001b\\u001fc\"");
        assertThat(str("\b\f")).isEqualTo("\"\\b\\f\"");
    }

    @Test
    void 한글과_ASCII_밖_문자는_그대로_둔다() {
        assertThat(str("이스케이프 없이 출력 · 경고")).isEqualTo("\"이스케이프 없이 출력 · 경고\"");
    }

    @Test
    void 함정_EL_식과_nginx_정규식_원문이_깨지지_않는다() {
        // ${}·$·|·괄호·'/'는 JSON에서 특별한 문자가 아니므로 그대로, 역슬래시만 두 번
        assertThat(str("JSP가 ${param.title}를 이스케이프 없이 출력한다"))
                .isEqualTo("\"JSP가 ${param.title}를 이스케이프 없이 출력한다\"");
        assertThat(str("location ~* \\.(zip|bak|sql|old|orig)$ { deny all; }"))
                .isEqualTo("\"location ~* \\\\.(zip|bak|sql|old|orig)$ { deny all; }\"");
        assertThat(str("/static/js/app.js")).isEqualTo("\"/static/js/app.js\"");
    }

    @Test
    void 객체는_넣은_순서대로_들여쓰기_2칸_줄바꿈_LF로_쓴다() {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("z", 1);
        inner.put("a", true);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("name", "layerscan");
        root.put("list", List.of("x", 2L));
        root.put("inner", inner);
        root.put("none", null);
        root.put("emptyList", List.of());
        root.put("emptyMap", Map.of());

        String json = JsonWriter.write(root);

        assertThat(json).isEqualTo("""
                {
                  "name": "layerscan",
                  "list": [
                    "x",
                    2
                  ],
                  "inner": {
                    "z": 1,
                    "a": true
                  },
                  "none": null,
                  "emptyList": [],
                  "emptyMap": {}
                }
                """);
        assertThat(json).doesNotContain("\r");
    }

    @Test
    void 함정_모르는_타입은_toString으로_흘리지_않고_예외() {
        assertThatThrownBy(() -> JsonWriter.write(List.of(1.5)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> JsonWriter.write(Arrays.asList(new Object())))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
