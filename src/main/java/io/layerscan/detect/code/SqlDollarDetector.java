package io.layerscan.detect.code;

import io.layerscan.detect.Detector;
import io.layerscan.index.MapperXmlIndex;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * CODE-001: MyBatis Mapper XML의 {@code ${}} 하나마다 경고를 낸다.
 *
 * <p>경고 id는 {@code CODE-001:<경로>:<줄>:<이름>} 형식이다. 한 줄에 {@code ${}}가 여럿이어도
 * 수집기가 어느 것인지 알 수 있도록 {@link #refOf}로 되찾는다. 이 형식은 이 클래스 안에서만 다룬다.</p>
 */
public final class SqlDollarDetector implements Detector {

    public static final String RULE_ID = "CODE-001";
    public static final String SOURCE = "builtin:" + RULE_ID;

    @Override
    public List<Alert> detect(ProjectIndex index) {
        return index.mappers().dollarRefs().stream()
                .sorted(Comparator.comparing(MapperXmlIndex.DollarRef::path)
                        .thenComparingInt(MapperXmlIndex.DollarRef::line))
                .map(ref -> new Alert(alertId(ref), SOURCE, Category.SQLI, "CWE-89",
                        new FileLocation(ref.path(), ref.line()),
                        "MyBatis ${" + ref.name() + "}는 값을 SQL에 그대로 이어 붙인다 ("
                                + simpleName(ref.namespace()) + "." + ref.statementId() + ")",
                        index.modules().moduleOf(ref.path())))
                .toList();
    }

    static String alertId(MapperXmlIndex.DollarRef ref) {
        return RULE_ID + ":" + ref.path() + ":" + ref.line() + ":" + ref.name();
    }

    /** 이 탐지기가 낸 경고라면, 그 경고의 {@code ${}}를 색인에서 되찾는다. */
    public static Optional<MapperXmlIndex.DollarRef> refOf(Alert alert, MapperXmlIndex mappers) {
        if (!SOURCE.equals(alert.source()) || !(alert.location() instanceof FileLocation location)) {
            return Optional.empty();
        }
        return mappers.refsAt(location.path(), location.line()).stream()
                .filter(ref -> alertId(ref).equals(alert.id()))
                .findFirst();
    }

    private static String simpleName(String fqcn) {
        return fqcn.substring(fqcn.lastIndexOf('.') + 1);
    }
}
