package io.layerscan.evidence;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DefenseCatalogTest {

    @Test
    void 기본_defenses_yml에는_샘플_앱_모듈_A의_XSS_필터가_있다() {
        DefenseCatalog catalog = DefenseCatalog.load();

        assertThat(catalog.xssFilters()).containsExactly("io.layerscan.sample.groupware.common.CommonXssFilter");
        assertThat(catalog.isXssFilter("io.layerscan.sample.groupware.common.CommonXssFilter")).isTrue();
        assertThat(catalog.isXssFilter("CommonXssFilter")).isTrue();
    }

    @Test
    void 목록에_없는_필터는_방어가_아니다() {
        DefenseCatalog catalog = DefenseCatalog.load();

        assertThat(catalog.isXssFilter("io.layerscan.sample.auth.config.RequestLoggingFilter")).isFalse();
        assertThat(catalog.isXssFilter("RequestLoggingFilter")).isFalse();
        assertThat(catalog.isXssFilter(null)).isFalse();
        // 단순 이름이 같아도 FQCN끼리 다르면 다른 클래스다
        assertThat(catalog.isXssFilter("other.pkg.CommonXssFilter")).isFalse();
    }

    @Test
    void FQCN끼리_일치와_클래스_이름만_일치를_구분한다() {
        DefenseCatalog catalog = DefenseCatalog.load();

        assertThat(catalog.match("io.layerscan.sample.groupware.common.CommonXssFilter"))
                .isEqualTo(DefenseCatalog.Match.QUALIFIED);
        assertThat(catalog.match("CommonXssFilter")).isEqualTo(DefenseCatalog.Match.SIMPLE_NAME);
        assertThat(catalog.match("other.pkg.CommonXssFilter")).isEqualTo(DefenseCatalog.Match.NONE);
        assertThat(DefenseCatalog.parse("xss:\n  filters:\n    - CommonXssFilter\n")
                .match("io.layerscan.sample.groupware.common.CommonXssFilter"))
                .isEqualTo(DefenseCatalog.Match.SIMPLE_NAME);
    }

    @Test
    void 키_하위_키_목록과_주석을_읽는다() {
        DefenseCatalog catalog = DefenseCatalog.parse(String.join("\n",
                "# 주석",
                "xss:",
                "  filters:      # 끝 주석",
                "    - HtmlEscapeFilter",
                "",
                "    - demo.web.XssFilter",
                "sql:",
                "  filters:",
                "    - NotAnXssFilter"));

        assertThat(catalog.xssFilters()).containsExactlyInAnyOrder("HtmlEscapeFilter", "demo.web.XssFilter");
        assertThat(catalog.isXssFilter("demo.shop.HtmlEscapeFilter")).isTrue();
        assertThat(catalog.isXssFilter("NotAnXssFilter")).isFalse();
    }

    @Test
    void 지원하지_않는_형식은_조용히_넘기지_않고_오류를_낸다() {
        assertThatThrownBy(() -> DefenseCatalog.parse("xss:\n  filters: [A, B]\n"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("2행");
    }
}
