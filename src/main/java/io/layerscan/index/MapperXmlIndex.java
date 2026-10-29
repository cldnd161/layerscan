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
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * MyBatis Mapper XML 색인. 루트 요소가 {@code <mapper namespace="...">}인 파일만 읽는다.
 *
 * <p>외부 DTD는 내려받지 않는다 (Mapper XML의 DOCTYPE이 인터넷 주소를 가리키므로).
 * XML 주석은 SAX ContentHandler로 전달되지 않으므로 주석 안의 {@code ${}}는 자연히 빠진다.
 * {@code #{}}는 대상이 아니다.</p>
 */
public final class MapperXmlIndex {

    /** select/insert/update/delete/sql 요소 하나. 줄은 시작 태그·끝 태그가 끝나는 줄이다. */
    public record Statement(String path, String namespace, String id, String kind, int startLine, int endLine) {
    }

    /** 요소 안의 {@code ${name}} 하나. */
    public record DollarRef(String path, String namespace, String statementId, String name, int line) {
    }

    private static final Set<String> STATEMENT_KINDS = Set.of("select", "insert", "update", "delete", "sql");
    private static final Pattern DOLLAR = Pattern.compile("\\$\\{([^}]*)}");

    private final List<Statement> statements;
    private final List<DollarRef> dollarRefs;
    private final int mapperFileCount;
    private final List<String> failedFiles;

    public MapperXmlIndex(List<Statement> statements, List<DollarRef> dollarRefs,
                          int mapperFileCount, List<String> failedFiles) {
        this.statements = List.copyOf(statements);
        this.dollarRefs = List.copyOf(dollarRefs);
        this.mapperFileCount = mapperFileCount;
        this.failedFiles = List.copyOf(failedFiles);
    }

    /** srcRoot 아래의 *.xml을 모두 살펴 Mapper XML만 색인한다. 경로는 srcRoot 기준 상대 경로('/')다. */
    public static MapperXmlIndex scan(Path srcRoot) throws IOException {
        Path root = srcRoot.toAbsolutePath().normalize();
        List<Path> files;
        try (Stream<Path> walk = Files.walk(root)) {
            files = walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".xml"))
                    .filter(p -> !RelativePaths.isUnderGit(RelativePaths.relative(root, p)))
                    .sorted()
                    .toList();
        }
        List<Statement> statements = new ArrayList<>();
        List<DollarRef> refs = new ArrayList<>();
        List<String> failed = new ArrayList<>();
        int mappers = 0;
        for (Path file : files) {
            String path = RelativePaths.relative(root, file);
            try {
                if (parse(path, Files.readString(file), statements, refs)) {
                    mappers++;
                }
            } catch (IOException | SAXException e) {
                failed.add(path);
            }
        }
        return new MapperXmlIndex(statements, refs, mappers, failed);
    }

    /**
     * XML 한 개를 읽는다. Mapper XML이면 결과 목록에 더하고 true, 아니면 false.
     *
     * @param path 결과에 기록할 상대 경로
     */
    static boolean parse(String path, String xml, List<Statement> statements, List<DollarRef> refs)
            throws IOException, SAXException {
        Handler handler = new Handler(path);
        try {
            newParser().parse(new InputSource(new StringReader(xml)), handler);
        } catch (NotMapperException e) {
            return false;
        }
        if (handler.namespace == null) {
            return false;
        }
        statements.addAll(handler.statements);
        refs.addAll(handler.refs);
        return true;
    }

    private static SAXParser newParser() throws SAXException {
        try {
            SAXParserFactory factory = SAXParserFactory.newInstance();
            factory.setNamespaceAware(false);
            factory.setValidating(false);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            SAXParser parser = factory.newSAXParser();
            // 혹시 외부 DTD에 접근하려 해도 막는다 (빈 문자열 = 허용 프로토콜 없음).
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            return parser;
        } catch (ParserConfigurationException e) {
            throw new SAXException(e);
        }
    }

    public List<Statement> statements() {
        return statements;
    }

    public List<DollarRef> dollarRefs() {
        return dollarRefs;
    }

    /** 한 파일·한 줄에 있는 {@code ${}} 목록. */
    public List<DollarRef> refsAt(String path, int line) {
        return dollarRefs.stream().filter(r -> r.path().equals(path) && r.line() == line).toList();
    }

    public int mapperFileCount() {
        return mapperFileCount;
    }

    /** 형식이 잘못되어 읽지 못한 XML 경로. */
    public List<String> failedFiles() {
        return failedFiles;
    }

    /** 루트 요소가 mapper가 아니면 나머지를 읽지 않고 멈추기 위한 신호. */
    private static final class NotMapperException extends SAXException {
        private static final long serialVersionUID = 1L;

        NotMapperException() {
            super("mapper가 아님");
        }
    }

    private static final class Handler extends DefaultHandler {
        private final String path;
        private final List<Statement> statements = new ArrayList<>();
        private final List<DollarRef> refs = new ArrayList<>();
        private Locator locator;
        private boolean rootSeen;
        private String namespace;

        private String statementId;
        private String statementKind;
        private int statementStart;
        // 현재 요소의 텍스트와, 글자마다의 줄 번호. 텍스트가 여러 조각으로 와도 ${}를 놓치지 않게 모은다.
        private final StringBuilder text = new StringBuilder();
        private final List<Integer> lines = new ArrayList<>();

        Handler(String path) {
            this.path = path;
        }

        @Override
        public void setDocumentLocator(Locator locator) {
            this.locator = locator;
        }

        @Override
        public InputSource resolveEntity(String publicId, String systemId) {
            return new InputSource(new StringReader(""));
        }

        @Override
        public void startElement(String uri, String localName, String qName, Attributes attributes)
                throws SAXException {
            if (!rootSeen) {
                rootSeen = true;
                if (!"mapper".equals(qName) || attributes.getValue("namespace") == null) {
                    throw new NotMapperException();
                }
                namespace = attributes.getValue("namespace");
                return;
            }
            flushText();
            if (statementId == null && STATEMENT_KINDS.contains(qName)) {
                statementId = attributes.getValue("id");
                statementKind = qName;
                statementStart = locator.getLineNumber();
            }
        }

        @Override
        public void endElement(String uri, String localName, String qName) {
            flushText();
            if (statementId != null && qName.equals(statementKind)) {
                statements.add(new Statement(path, namespace, statementId, statementKind,
                        statementStart, locator.getLineNumber()));
                statementId = null;
                statementKind = null;
            }
        }

        @Override
        public void characters(char[] ch, int start, int length) {
            if (statementId == null) {
                return;
            }
            // Locator는 이 조각이 "끝나는" 위치를 준다. 조각 안의 줄바꿈 수만큼 거슬러 시작 줄을 구한다.
            int newlines = 0;
            for (int i = start; i < start + length; i++) {
                if (ch[i] == '\n') {
                    newlines++;
                }
            }
            int line = locator.getLineNumber() - newlines;
            for (int i = start; i < start + length; i++) {
                text.append(ch[i]);
                lines.add(line);
                if (ch[i] == '\n') {
                    line++;
                }
            }
        }

        private void flushText() {
            if (statementId != null && text.length() > 0) {
                Matcher m = DOLLAR.matcher(text);
                while (m.find()) {
                    refs.add(new DollarRef(path, namespace, statementId, m.group(1).trim(), lines.get(m.start())));
                }
            }
            text.setLength(0);
            lines.clear();
        }
    }
}
