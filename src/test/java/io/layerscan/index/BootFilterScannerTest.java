package io.layerscan.index;

import io.layerscan.index.FilterIndex.RegisteredFilter;
import io.layerscan.model.FileLocation;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/** FilterRegistrationBean 등록 읽기 (JavaParser — 집 PC에서 확인). */
class BootFilterScannerTest {

    private static final Path ROOT = Path.of("src/test/resources/fixtures/boot-filters");
    private static final String CONFIG = "web/src/main/java/demo/web/FilterConfig.java";

    private static List<RegisteredFilter> scan() throws Exception {
        return new BootFilterScanner().scan(ROOT, new ModuleLocator(ROOT));
    }

    @Test
    void Bean_메서드의_생성자_방식_setFilter_방식_리터럴_패턴을_읽는다() throws Exception {
        assertThat(scan())
                .extracting(RegisteredFilter::simpleClassName, RegisteredFilter::urlPatterns,
                        RegisteredFilter::scopeUnknown, RegisteredFilter::location)
                .containsExactly(
                        tuple("HtmlEscapeFilter", List.of("/view/*", "/board/*"), false, new FileLocation(CONFIG, 16)),
                        tuple("AuditFilter", List.of("/admin/*"), false, new FileLocation(CONFIG, 23)),
                        tuple("TraceFilter", List.of(), true, new FileLocation(CONFIG, 31)),
                        tuple("GzipFilter", List.of("/*"), false, new FileLocation(CONFIG, 38)));
    }

    @Test
    void 변수로_넘긴_패턴은_범위_미확인이고_패턴을_안_정하면_Boot_기본값_슬래시_별() throws Exception {
        List<RegisteredFilter> filters = scan();

        RegisteredFilter trace = filters.stream().filter(f -> f.simpleClassName().equals("TraceFilter")).findFirst()
                .orElseThrow();
        RegisteredFilter gzip = filters.stream().filter(f -> f.simpleClassName().equals("GzipFilter")).findFirst()
                .orElseThrow();
        assertThat(trace.coverage("/api/x")).isEqualTo(FilterIndex.Coverage.UNKNOWN);
        assertThat(gzip.coverage(null)).isEqualTo(FilterIndex.Coverage.COVERED);
    }

    @Test
    void Bean_메서드가_아닌_곳의_new_FilterRegistrationBean은_등록이_아니다() throws Exception {
        assertThat(scan()).extracting(RegisteredFilter::simpleClassName).doesNotContain("UnusedFilter");
    }

    @Test
    void 모듈과_출처를_기록한다() throws Exception {
        assertThat(scan()).allSatisfy(f -> {
            assertThat(f.module()).isEqualTo("web");
            assertThat(f.source()).isEqualTo(FilterIndex.Source.FILTER_REGISTRATION_BEAN);
        });
    }
}
