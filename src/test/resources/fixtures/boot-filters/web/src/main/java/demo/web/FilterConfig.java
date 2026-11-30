package demo.web;

import java.util.Arrays;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class FilterConfig {

    private static final String API = "/api/*";

    @Bean
    public FilterRegistrationBean<HtmlEscapeFilter> escapeFilter() {
        FilterRegistrationBean<HtmlEscapeFilter> bean = new FilterRegistrationBean<>(new HtmlEscapeFilter());
        bean.addUrlPatterns("/view/*", "/board/*");
        return bean;
    }

    @Bean
    public FilterRegistrationBean<AuditFilter> auditFilter() {
        FilterRegistrationBean<AuditFilter> bean = new FilterRegistrationBean<>();
        bean.setFilter(new AuditFilter());
        bean.setUrlPatterns(Arrays.asList("/admin/*"));
        return bean;
    }

    @Bean
    public FilterRegistrationBean<TraceFilter> traceFilter() {
        FilterRegistrationBean<TraceFilter> bean = new FilterRegistrationBean<>(new TraceFilter());
        bean.addUrlPatterns(API);
        return bean;
    }

    @Bean
    public FilterRegistrationBean<GzipFilter> gzipFilter() {
        return new FilterRegistrationBean<>(new GzipFilter());
    }

    public FilterRegistrationBean<UnusedFilter> unusedHelper() {
        FilterRegistrationBean<UnusedFilter> bean = new FilterRegistrationBean<>(new UnusedFilter());
        bean.addUrlPatterns("/*");
        return bean;
    }
}
