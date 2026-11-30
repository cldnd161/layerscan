package io.layerscan.index;

import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.Locator;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;

import io.layerscan.model.FileLocation;

/**
 * 모듈별 서블릿 필터 등록 목록. 축 ③ 중간 방어 수집기가 "이 모듈에 XSS 필터가 실제로 등록돼 있는가"를 본다.
 *
 * <p>Spring MVC의 web.xml은 이 클래스가 읽는다 (JDK SAX). Spring Boot의 FilterRegistrationBean은
 * {@link BootFilterScanner}(JavaParser)가 읽어 {@link #with}로 더한다.</p>
 *
 * <p>web.xml의 DOCTYPE은 허용하되 외부 DTD·외부 엔티티는 읽지 않는다 (XXE 방지: 보안 도구가 XXE에 취약하면 안 된다). 내부 엔티티 폭탄은 FEATURE_SECURE_PROCESSING의 한도로 막는다.
 * 읽지 못한 web.xml은 {@link #failedFiles()}에 모듈과 함께 남겨, "필터 없음"이 아니라 "확인 못 함"으로 다루게 한다.</p>
 *
 * <p>범위 밖: {@code @WebFilter}, Filter를 구현한 {@code @Component}, dispatcher 구분,
 * DelegatingFilterProxy·Spring Security 필터 체인.</p>
 */
public final class FilterIndex {

    public enum Source {
        WEB_XML("web.xml"),
        FILTER_REGISTRATION_BEAN("FilterRegistrationBean");

        private final String label;

        Source(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** 요청 경로가 필터 범위 안인지. */
    public enum Coverage { COVERED, NOT_COVERED, UNKNOWN }

    /**
     * 필터 등록 하나.
     *
     * @param filterClass  필터 클래스 (원문 그대로, FQCN 또는 단순 이름). 알 수 없으면 null.
     * @param urlPatterns  url-pattern 목록
     * @param scopeUnknown 범위를 확정할 수 없음 (servlet-name 매핑, 리터럴이 아닌 패턴 등)
     * @param location     등록 위치 (web.xml의 첫 filter-mapping, 또는 new FilterRegistrationBean 줄)
     */
    public record RegisteredFilter(String module, String filterClass, List<String> urlPatterns,
                                   boolean scopeUnknown, Source source, FileLocation location) {
        public RegisteredFilter {
            urlPatterns = List.copyOf(urlPatterns);
        }

        /** 클래스 단순 이름. 모르면 null. */
        public String simpleClassName() {
            return filterClass == null ? null : filterClass.substring(filterClass.lastIndexOf('.') + 1);
        }

        /**
         * 서블릿 규칙으로 요청 경로가 범위 안인지 본다 (정확히 일치 / {@code /x/*} 앞부분 / {@code *.ext} 확장자).
         * {@code /*}는 모든 경로를 덮는다. 요청 경로가 null이면 {@code /*}가 아닌 한 UNKNOWN이다.
         */
        public Coverage coverage(String requestPath) {
            if (urlPatterns.contains("/*")) {
                return Coverage.COVERED;
            }
            if (requestPath == null) {
                return Coverage.UNKNOWN;
            }
            for (String pattern : urlPatterns) {
                if (pattern.equals(requestPath)) {
                    return Coverage.COVERED;
                }
                if (pattern.endsWith("/*")) {
                    String prefix = pattern.substring(0, pattern.length() - 2);
                    if (requestPath.equals(prefix) || requestPath.startsWith(prefix + "/")) {
                        return Coverage.COVERED;
                    }
                }
                if (pattern.startsWith("*.") && requestPath.endsWith(pattern.substring(1))) {
                    return Coverage.COVERED;
                }
            }
            // "/"(기본 서블릿)는 필터 범위를 정적으로 정하기 어렵다.
            return scopeUnknown || urlPatterns.contains("/") ? Coverage.UNKNOWN : Coverage.NOT_COVERED;
        }
    }

    /** 읽지 못한 설정 파일. */
    public record FailedFile(String path, String module) {
    }

    private final List<RegisteredFilter> filters;
    private final List<FailedFile> failedFiles;

    public FilterIndex(List<RegisteredFilter> filters, List<FailedFile> failedFiles) {
        this.filters = List.copyOf(filters);
        this.failedFiles = List.copyOf(failedFiles);
    }

    public static FilterIndex empty() {
        return new FilterIndex(List.of(), List.of());
    }

    /** --src 아래의 web.xml을 모두 읽는다. */
    public static FilterIndex scanWebXml(Path srcRoot) throws IOException {
        Path root = srcRoot.toAbsolutePath().normalize();
        ModuleLocator modules = new ModuleLocator(root);
        List<Path> files;
        try (Stream<Path> walk = Files.walk(root)) {
            files = walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().equals("web.xml"))
                    .filter(p -> !RelativePaths.isUnderGit(RelativePaths.relative(root, p)))
                    .sorted()
                    .toList();
        }
        List<RegisteredFilter> filters = new ArrayList<>();
        List<FailedFile> failed = new ArrayList<>();
        for (Path file : files) {
            String path = RelativePaths.relative(root, file);
            String module = modules.moduleOf(path);
            try {
                filters.addAll(parseWebXml(path, Files.readString(file), module));
            } catch (SAXException e) {
                failed.add(new FailedFile(path, module));
            }
        }
        return new FilterIndex(filters, failed);
    }

    /** 다른 출처(FilterRegistrationBean 등)의 등록을 더한 색인. */
    public FilterIndex with(List<RegisteredFilter> more) {
        List<RegisteredFilter> all = new ArrayList<>(filters);
        all.addAll(more);
        return new FilterIndex(all, failedFiles);
    }

    public List<RegisteredFilter> filters() {
        return filters;
    }

    public List<FailedFile> failedFiles() {
        return failedFiles;
    }

    public List<RegisteredFilter> inModule(String module) {
        return filters.stream().filter(f -> Objects.equals(f.module(), module)).toList();
    }

    public List<FailedFile> failedInModule(String module) {
        return failedFiles.stream().filter(f -> Objects.equals(f.module(), module)).toList();
    }

    // ------------------------------------------------------------------ web.xml

    /**
     * web.xml 한 개. filter의 이름 ↔ 클래스와 filter-mapping의 이름 ↔ url-pattern을 잇는다.
     * 매핑이 없는 filter는 등록이 아니다. servlet-name 매핑은 "범위 미확인"이다.
     *
     * @throws SAXException 형식 오류이거나 엔티티 확장 한도를 넘을 때
     */
    public static List<RegisteredFilter> parseWebXml(String path, String xml, String module)
            throws SAXException, IOException {
        WebXmlHandler handler = new WebXmlHandler();
        newParser().parse(new InputSource(new StringReader(xml)), handler);

        Map<String, Mapping> byFilter = new LinkedHashMap<>();
        for (Mapping mapping : handler.mappings) {
            Mapping merged = byFilter.computeIfAbsent(mapping.filterName, n -> new Mapping(n, mapping.line));
            merged.urlPatterns.addAll(mapping.urlPatterns);
            merged.servletNamed |= mapping.servletNamed;
        }
        List<RegisteredFilter> result = new ArrayList<>();
        for (Mapping mapping : byFilter.values()) {
            if (!handler.filterClasses.containsKey(mapping.filterName)) {
                continue;
            }
            // 클래스가 비어 있으면(풀리지 않은 외부 엔티티 등) null = "클래스 모름"으로 등록한다.
            String filterClass = handler.filterClasses.get(mapping.filterName);
            result.add(new RegisteredFilter(module, filterClass, mapping.urlPatterns, mapping.servletNamed,
                    Source.WEB_XML, new FileLocation(path, mapping.line)));
        }
        return result;
    }

    private static SAXParser newParser() throws SAXException {
        try {
            SAXParserFactory factory = SAXParserFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setValidating(false);
            // DOCTYPE은 허용한다 (Servlet 2.3 이하 레거시 web.xml에 흔함). 대신 외부 DTD·외부 엔티티는 읽지 않고,
            // FEATURE_SECURE_PROCESSING으로 엔티티 확장 수를 제한한다 (내부 엔티티 폭탄 → 파싱 오류 → 실패 기록).
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            SAXParser parser = factory.newSAXParser();
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            return parser;
        } catch (ParserConfigurationException e) {
            throw new SAXException(e);
        }
    }

    private static final class Mapping {
        final String filterName;
        final int line;
        final List<String> urlPatterns = new ArrayList<>();
        boolean servletNamed;

        Mapping(String filterName, int line) {
            this.filterName = filterName;
            this.line = line;
        }
    }

    private static final class WebXmlHandler extends DefaultHandler {
        final Map<String, String> filterClasses = new LinkedHashMap<>();
        final List<Mapping> mappings = new ArrayList<>();

        private Locator locator;
        private final StringBuilder text = new StringBuilder();
        private boolean inFilter;
        private boolean inMapping;
        private String name;
        private String filterClass;
        private int mappingLine;
        private final List<String> patterns = new ArrayList<>();
        private boolean servletNamed;

        @Override
        public void setDocumentLocator(Locator locator) {
            this.locator = locator;
        }

        /** 혹시 외부 엔티티·DTD를 읽으려 해도 빈 내용으로 바꾼다 (외부 로딩 차단 설정과 함께 이중으로 막음). */
        @Override
        public InputSource resolveEntity(String publicId, String systemId) {
            return new InputSource(new StringReader(""));
        }

        @Override
        public void startElement(String uri, String localName, String qName, Attributes attributes) {
            text.setLength(0);
            switch (localName) {
                case "filter" -> {
                    inFilter = true;
                    name = null;
                    filterClass = null;
                }
                case "filter-mapping" -> {
                    inMapping = true;
                    name = null;
                    patterns.clear();
                    servletNamed = false;
                    mappingLine = locator.getLineNumber();
                }
                default -> {
                }
            }
        }

        @Override
        public void endElement(String uri, String localName, String qName) {
            String value = text.toString().trim();
            text.setLength(0);
            if (inFilter) {
                switch (localName) {
                    case "filter-name" -> name = value;
                    case "filter-class" -> filterClass = value.isBlank() ? null : value;
                    case "filter" -> {
                        if (name != null) {
                            filterClasses.put(name, filterClass);
                        }
                        inFilter = false;
                    }
                    default -> {
                    }
                }
            } else if (inMapping) {
                switch (localName) {
                    case "filter-name" -> name = value;
                    case "url-pattern" -> patterns.add(value);
                    case "servlet-name" -> servletNamed = true;
                    case "filter-mapping" -> {
                        if (name != null) {
                            Mapping mapping = new Mapping(name, mappingLine);
                            mapping.urlPatterns.addAll(patterns);
                            mapping.servletNamed = servletNamed;
                            mappings.add(mapping);
                        }
                        inMapping = false;
                    }
                    default -> {
                    }
                }
            }
        }

        @Override
        public void characters(char[] ch, int start, int length) {
            text.append(ch, start, length);
        }
    }
}
