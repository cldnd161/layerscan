package io.layerscan.eval;

import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ProjectIndex;
import io.layerscan.index.SourceIndex;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * 매칭 2번 규칙에 쓰는 경계 (10/19 결정): Java는 메서드, MyBatis XML은 {@code <select>} 등 SQL 요소.
 * 경로는 정답표 기준이다 ({@link EvalPaths#ofSource}).
 *
 * <p>JSP 등 그 밖의 파일은 경계를 쓰지 않는다 (줄이 같을 때만 맞음).</p>
 */
public record Boundaries(List<Range> ranges) {

    /** 경계 하나. name은 표시용 (예: "BoardService.searchBoard", "select searchByTitle"). */
    public record Range(String path, int startLine, int endLine, String name) {
        boolean contains(int line) {
            return line >= startLine && line <= endLine;
        }
    }

    public Boundaries {
        ranges = List.copyOf(ranges);
    }

    public static Boundaries none() {
        return new Boundaries(List.of());
    }

    /** 소스 색인의 메서드와 Mapper XML 요소에서 만든다. 소스 색인이 없으면 비어 있다. */
    public static Boundaries from(ProjectIndex index, EvalPaths paths) {
        if (index == null || index.srcRoot() == null) {
            return none();
        }
        List<Range> ranges = new ArrayList<>();
        for (SourceIndex.MethodInfo m : index.sources().methods()) {
            if (m.startLine() > 0 && m.endLine() >= m.startLine()) {
                ranges.add(new Range(paths.ofSource(m.path()), m.startLine(), m.endLine(), m.displayName()));
            }
        }
        for (MapperXmlIndex.Statement s : index.mappers().statements()) {
            if (s.startLine() > 0 && s.endLine() >= s.startLine()) {
                ranges.add(new Range(paths.ofSource(s.path()), s.startLine(), s.endLine(), s.kind() + " " + s.id()));
            }
        }
        return new Boundaries(ranges);
    }

    /** 이 파일에 경계 정보가 하나라도 있는가. */
    public boolean known(String path) {
        return ranges.stream().anyMatch(r -> r.path().equals(path));
    }

    /** 이 줄을 감싸는 가장 안쪽 경계 (중첩·람다 등으로 겹치면 가장 짧은 것). */
    public Optional<Range> at(String path, int line) {
        return ranges.stream().filter(r -> r.path().equals(path) && r.contains(line))
                .min((a, b) -> Integer.compare(a.endLine() - a.startLine(), b.endLine() - b.startLine()));
    }

    /** 경계를 쓰는 파일 종류: Java와 XML(Mapper)만. JSP는 줄이 같을 때만 맞는다. */
    static boolean applies(String path) {
        return path.endsWith(".java") || path.endsWith(".xml");
    }
}
