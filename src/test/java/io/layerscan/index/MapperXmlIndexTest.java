package io.layerscan.index;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class MapperXmlIndexTest {

    private static final Path FIXTURES = Path.of("src/test/resources/fixtures/mapper");

    @Test
    void 요소_안의_달러_치환마다_이름_줄_소속_요소를_기록한다() throws Exception {
        MapperXmlIndex index = MapperXmlIndex.scan(FIXTURES);

        assertThat(index.dollarRefs())
                .extracting(MapperXmlIndex.DollarRef::name, MapperXmlIndex.DollarRef::line,
                        MapperXmlIndex.DollarRef::statementId, MapperXmlIndex.DollarRef::namespace)
                .containsExactly(
                        tuple("sortColumn", 8, "findByName", "demo.shop.ItemMapper"),
                        tuple("extraColumn", 10, "columns", "demo.shop.ItemMapper"),
                        tuple("kind", 14, "search", "demo.shop.ItemMapper"),
                        tuple("limit", 17, "countBelow", "demo.shop.ItemMapper"));
        assertThat(index.dollarRefs()).allMatch(r -> r.path().equals("ItemMapper.xml"));
    }

    @Test
    void 요소의_시작_줄과_끝_줄을_기록한다() throws Exception {
        MapperXmlIndex index = MapperXmlIndex.scan(FIXTURES);

        assertThat(index.statements())
                .extracting(MapperXmlIndex.Statement::id, MapperXmlIndex.Statement::kind,
                        MapperXmlIndex.Statement::startLine, MapperXmlIndex.Statement::endLine)
                .containsExactly(
                        tuple("findByName", "select", 5, 9),
                        tuple("columns", "sql", 10, 10),
                        tuple("search", "select", 11, 16),
                        tuple("countBelow", "select", 17, 17));
    }

    @Test
    void 주석_안의_달러_치환과_샵_바인딩은_세지_않는다() throws Exception {
        MapperXmlIndex index = MapperXmlIndex.scan(FIXTURES);

        assertThat(index.dollarRefs()).extracting(MapperXmlIndex.DollarRef::name)
                .doesNotContain("commented", "name");
    }

    @Test
    void 외부_DTD를_읽지_않고_파싱한다() throws Exception {
        // ItemMapper.xml의 DOCTYPE은 존재하지 않는 file: 경로를 가리킨다. 읽으려 했다면 실패 목록에 들어간다.
        MapperXmlIndex index = MapperXmlIndex.scan(FIXTURES);

        assertThat(index.failedFiles()).containsExactly("broken.xml");
        assertThat(index.mapperFileCount()).isEqualTo(1);
    }

    @Test
    void 루트가_mapper가_아닌_XML의_달러_치환은_세지_않는다() throws Exception {
        List<MapperXmlIndex.Statement> statements = new ArrayList<>();
        List<MapperXmlIndex.DollarRef> refs = new ArrayList<>();

        boolean mapper = MapperXmlIndex.parse("beans.xml",
                "<beans><bean><property value=\"${jdbc.url}\"/></bean><select id=\"x\">${y}</select></beans>",
                statements, refs);

        assertThat(mapper).isFalse();
        assertThat(refs).isEmpty();
    }

    @Test
    void namespace가_없는_mapper는_Mapper_XML로_보지_않는다() throws Exception {
        List<MapperXmlIndex.DollarRef> refs = new ArrayList<>();

        boolean mapper = MapperXmlIndex.parse("x.xml", "<mapper><select id=\"a\">${b}</select></mapper>",
                new ArrayList<>(), refs);

        assertThat(mapper).isFalse();
        assertThat(refs).isEmpty();
    }
}
