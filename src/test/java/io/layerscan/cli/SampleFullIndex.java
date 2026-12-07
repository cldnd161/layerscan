package io.layerscan.cli;

import io.layerscan.index.FilterIndex;
import io.layerscan.index.JspIndex;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ModuleLocator;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.ProjectIndexer;
import io.layerscan.index.SourceIndex;
import io.layerscan.index.ArgValue;
import io.layerscan.index.SourceIndex.CallSite;
import io.layerscan.index.SourceIndex.HandlerInfo;
import io.layerscan.index.SourceIndex.MethodInfo;
import io.layerscan.index.SourceIndex.ParamInfo;
import io.layerscan.index.SourceIndex.ReturnPoint;
import io.layerscan.index.SourceIndex.TypeInfo;
import io.layerscan.index.SourceIndex.TypeKind;
import io.layerscan.model.FileLocation;

import java.io.IOException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 세트 1·2·8 전체 7건이 나오는 색인 (JDK만, 12/4 P5-b eval 테스트용).
 *
 * <p>JavaParser가 만들어야 할 부분(세트 1의 Controller → Service → Mapper 호출 2단계, 세트 8의 두 preview 핸들러)만
 * 샘플 원문 그대로 손으로 짜고, Mapper XML·JSP·web.xml은 실제 파일을 읽는다. 모듈 B의 FilterRegistrationBean은
 * WebConfig.java 그대로다. 실제 색인으로 보는 확인은 실제 색인을 쓰는 SampleScanIntegrationTest·EvalIntegrationTest가 한다.</p>
 */
final class SampleFullIndex {

    static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final String B = "module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/";
    private static final String PKG = "io.layerscan.sample.groupware.board.";
    private static final String S = "java.lang.String";

    private SampleFullIndex() {
    }

    /** 이 색인을 돌려주는 색인기 (root는 무시). */
    static ProjectIndexer indexer() {
        return root -> index();
    }

    static ProjectIndex index() throws IOException {
        MethodInfo selectBoardList = m("BoardMapper", "selectBoardList", Set.of(), 11, 11,
                p("sortColumn", 11, "Param=sortColumn"));
        MethodInfo searchByTitle = m("BoardMapper", "searchByTitle", Set.of(), 13, 13,
                p("keyword", 13, "Param=keyword"), p("days", 13, "Param=days"));
        MethodInfo getBoardList = m("BoardService", "getBoardList", Set.of(), 17, 26, p("sort", 17));
        MethodInfo searchBoard = m("BoardService", "searchBoard", Set.of(), 31, 33, p("keyword", 31), p("days", 31));
        MethodInfo list = m("BoardController", "list", Set.of("RequestMapping"), 19, 24,
                p("sort", 20, "RequestParam=sort"), new ParamInfo("model", "org.springframework.ui.Model", Map.of(), 21));
        MethodInfo search = m("BoardController", "search", Set.of("RequestMapping"), 26, 32,
                p("keyword", 27, "RequestParam=keyword"), p("days", 28, "RequestParam=days"),
                new ParamInfo("model", "org.springframework.ui.Model", Map.of(), 29));
        MethodInfo previewA = m("BoardController", "preview", Set.of("GetMapping", "ResponseBody"), 34, 38,
                p("name", 36, "RequestParam=name"));
        MethodInfo previewB = new MethodInfo("io.layerscan.sample.auth.AuthPreviewController", "preview",
                List.of(p("name", 15, "RequestParam=name")), Set.of("GetMapping", "ResponseBody"),
                "module-b-auth/src/main/java/io/layerscan/sample/auth/AuthPreviewController.java", 13, 17);
        List<CallSite> calls = List.of(
                new CallSite(getBoardList, selectBoardList, List.of(new ArgValue.LocalVar("sortColumn", S,
                        List.of(new ArgValue.CallOnVar("sortType", PKG + "SortType", "column", "sortType.column()", 24)),
                        "sortColumn", 25)), 25, "boardMapper.selectBoardList(sortColumn)"),
                new CallSite(searchBoard, searchByTitle, List.of(new ArgValue.Param(0, "keyword", "keyword", 32),
                        new ArgValue.Param(1, "days", "days", 32)), 32, "boardMapper.searchByTitle(keyword, days)"),
                new CallSite(list, getBoardList, List.of(new ArgValue.Param(0, "sort", "sort", 22)), 22,
                        "boardService.getBoardList(sort)"),
                new CallSite(search, searchBoard, List.of(new ArgValue.Param(0, "keyword", "keyword", 30),
                        new ArgValue.Param(1, "days", "days", 30)), 30, "boardService.searchBoard(keyword, days)"));
        SourceIndex sources = new SourceIndex(
                List.of(t("BoardController", TypeKind.CLASS, "Controller", "RequestMapping"),
                        t("BoardService", TypeKind.CLASS, "Service"), t("BoardMapper", TypeKind.INTERFACE, "Mapper"),
                        t("SortType", TypeKind.ENUM)),
                List.of(selectBoardList, searchByTitle, getBoardList, searchBoard, list, search, previewA, previewB),
                calls, List.of(handler(previewA, "/board/preview", 37), handler(previewB, "/auth/preview", 16)),
                new SourceIndex.Stats(0, 0, 0, 0));
        FilterIndex filters = FilterIndex.scanWebXml(ROOT).with(List.of(new FilterIndex.RegisteredFilter(
                "module-b-auth", "RequestLoggingFilter", List.of("/*"), false,
                FilterIndex.Source.FILTER_REGISTRATION_BEAN,
                new FileLocation("module-b-auth/src/main/java/io/layerscan/sample/auth/config/WebConfig.java", 12))));
        return new ProjectIndex(ROOT, sources, MapperXmlIndex.scan(ROOT), new ModuleLocator(ROOT), JspIndex.scan(ROOT),
                filters);
    }

    private static ParamInfo p(String name, int line, String... annotations) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String a : annotations) {
            int eq = a.indexOf('=');
            map.put(eq < 0 ? a : a.substring(0, eq), eq < 0 ? "" : a.substring(eq + 1));
        }
        return new ParamInfo(name, S, map, line);
    }

    private static MethodInfo m(String owner, String name, Set<String> annotations, int start, int end,
                                ParamInfo... params) {
        return new MethodInfo(PKG + owner, name, List.of(params), annotations, B + owner + ".java", start, end);
    }

    private static TypeInfo t(String name, TypeKind kind, String... annotations) {
        return new TypeInfo(PKG + name, kind, B + name + ".java", Set.of(annotations), Map.of(), List.of());
    }

    private static HandlerInfo handler(MethodInfo method, String path, int line) {
        return new HandlerInfo(method, path, true, "text/html;charset=UTF-8", "String", List.of(new ReturnPoint(line,
                "\"<div class=\\\"preview\\\">\" + name + \"</div>\"", List.of("name"), List.of("name"))));
    }
}
