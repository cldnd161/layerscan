package io.layerscan.model;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AlertTest {

    private static final Location LOCATION = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);

    private static Alert withModule(String module) {
        return new Alert("CODE-001-1", "builtin:CODE-001", Category.SQLI, "CWE-89", LOCATION, "MyBatis ${} 사용", module);
    }

    @Test
    void 모듈을_모르면_null로_만들_수_있다() {
        assertThat(withModule(null).module()).isNull();
    }

    @Test
    void 모듈_값이_있으면_그대로_둔다() {
        assertThat(withModule("board-web").module()).isEqualTo("board-web");
    }

    @Test
    void 빈_문자열이나_공백_모듈은_거부한다() {
        assertThatThrownBy(() -> withModule("")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> withModule("   ")).isInstanceOf(IllegalArgumentException.class);
    }
}
