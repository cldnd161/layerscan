package io.layerscan.evidence;

import io.layerscan.index.FilterIndex;
import io.layerscan.index.FilterIndex.Coverage;
import io.layerscan.index.FilterIndex.RegisteredFilter;
import io.layerscan.index.OutputContext;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Location;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * 축 ③ 중간 방어 (XSS만): 경고의 모듈에 방어 목록({@link DefenseCatalog})의 XSS 필터가 실제로 등록돼 있는가.
 *
 * <table>
 *   <tr><th>상황</th><th>결과</th></tr>
 *   <tr><td>XSS 필터 등록(FQCN 일치) + 요청 경로가 범위 안 + HTML 본문·속성 맥락</td><td>LOWERS / STRONG</td></tr>
 *   <tr><td>위와 같지만 클래스 이름만 일치</td><td>LOWERS / WEAK</td></tr>
 *   <tr><td>위와 같지만 script·URL·이벤트 속성·HTML 주석 맥락 (또는 맥락 모름)</td><td>LOWERS / WEAK</td></tr>
 *   <tr><td>XSS 필터 등록, 요청 경로를 모르거나 범위 미확인</td><td>UNKNOWN / WEAK</td></tr>
 *   <tr><td>XSS 필터 등록, 요청 경로가 범위 밖</td><td>RAISES / WEAK</td></tr>
 *   <tr><td>모듈에 XSS 필터 없음</td><td>RAISES / WEAK</td></tr>
 * </table>
 *
 * <p>설계 F-2: SQLI 등 다른 유형에는 이 근거를 붙이지 않는다 (XSS 필터는 SQL 문맥을 막지 못함).
 * 필터의 안쪽 구현은 확인하지 않으므로, 규칙표에서도 확신도는 MEDIUM까지만 준다.</p>
 */
public final class DefenseCollector implements EvidenceCollector {

    private static final Set<OutputContext> FILTER_FITS = Set.of(OutputContext.HTML_BODY, OutputContext.HTML_ATTR);

    private final DefenseCatalog catalog;
    private final List<OutputSite.Resolver> resolvers;

    public DefenseCollector(DefenseCatalog catalog, List<OutputSite.Resolver> resolvers) {
        this.catalog = catalog;
        this.resolvers = List.copyOf(resolvers);
    }

    /** 기본: defenses.yml + JSP·Java(@ResponseBody) 출력 지점. */
    public static DefenseCollector standard() {
        return new DefenseCollector(DefenseCatalog.load(), OutputSite.standard());
    }

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        if (alert.category() != Category.XSS) {
            return List.of();
        }
        String module = alert.module();
        if (module == null) {
            return List.of(evidence(Effect.UNKNOWN, Strength.WEAK,
                    "모듈을 판별하지 못해 XSS 필터 등록을 확인할 수 없음", alert.location(), List.of()));
        }
        OutputSite site = resolvers.stream()
                .map(r -> r.resolve(alert, index))
                .flatMap(Optional::stream)
                .findFirst()
                .orElse(new OutputSite(null, null));

        FilterIndex filters = index.filters();
        List<RegisteredFilter> registered = filters.inModule(module);
        List<RegisteredFilter> xss = registered.stream().filter(f -> catalog.isXssFilter(f.filterClass())).toList();

        if (!xss.isEmpty()) {
            // 등록이 하나면 근거 위치와 같으므로 trace를 비운다 (콘솔 중복 방지).
            List<TraceStep> trace = xss.size() < 2 ? List.of() : xss.stream()
                    .map(f -> new TraceStep(f.location(), f.source().label() + ": " + f.simpleClassName()
                            + " → " + patterns(f)))
                    .toList();
            // 범위가 덮는 등록 중 FQCN으로 확인한 것을 먼저 쓴다.
            Optional<RegisteredFilter> covering = xss.stream()
                    .filter(f -> f.coverage(site.requestPath()) == Coverage.COVERED)
                    .min(Comparator.comparing(f -> catalog.match(f.filterClass()) != DefenseCatalog.Match.QUALIFIED));
            if (covering.isPresent()) {
                RegisteredFilter f = covering.get();
                // 등록 위치는 근거 위치(f.location())로만 보인다. 소명 초안에는 규칙표가 위치를 붙인다 (12/3 위치 정리).
                String registeredAt = "모듈 " + module + "에 XSS 필터 " + f.simpleClassName() + " 등록, 범위 "
                        + patterns(f);
                boolean qualified = catalog.match(f.filterClass()) == DefenseCatalog.Match.QUALIFIED;
                boolean fits = site.context() != null && FILTER_FITS.contains(site.context());
                if (qualified && fits) {
                    return List.of(evidence(Effect.LOWERS, Strength.STRONG, registeredAt, f.location(), trace));
                }
                // 강한 근거는 "그 모듈에서 실제로 확인한 것"만: 맥락이 안 맞거나 클래스 이름만 맞으면 약하게 둔다.
                String summary = registeredAt;
                if (!fits) {
                    String where = site.context() == null ? "출력 맥락 모름" : site.context().label();
                    summary += " - 맥락에 맞지 않을 수 있는 방어 (" + where + ")";
                }
                if (!qualified) {
                    summary += " (클래스 이름만 일치)";
                }
                return List.of(evidence(Effect.LOWERS, Strength.WEAK, summary, f.location(), trace));
            }
            boolean unknown = site.requestPath() == null
                    || xss.stream().anyMatch(f -> f.coverage(site.requestPath()) == Coverage.UNKNOWN);
            RegisteredFilter first = xss.get(0);
            if (unknown) {
                String why = site.requestPath() == null ? "이 경고의 요청 경로가 범위 안인지 확인 안 됨"
                        : "범위를 정적으로 확정할 수 없음";
                return List.of(evidence(Effect.UNKNOWN, Strength.WEAK,
                        "필터 " + first.simpleClassName() + " 등록됨 (범위 " + patterns(first) + "), " + why,
                        first.location(), trace));
            }
            return List.of(evidence(Effect.RAISES, Strength.WEAK,
                    "필터 " + first.simpleClassName() + " 등록됨 (범위 " + patterns(first) + "), 요청 경로 "
                            + site.requestPath() + "는 범위 밖", first.location(), trace));
        }

        if (!filters.failedInModule(module).isEmpty()) {
            return List.of(evidence(Effect.UNKNOWN, Strength.WEAK,
                    "모듈 " + module + "의 web.xml을 읽지 못해 XSS 필터 등록을 확인할 수 없음",
                    FileLocation.of(filters.failedInModule(module).get(0).path()), List.of()));
        }
        if (registered.stream().anyMatch(f -> f.filterClass() == null)) {
            return List.of(evidence(Effect.UNKNOWN, Strength.WEAK,
                    "모듈 " + module + "에 클래스를 확인하지 못한 필터 등록이 있음", alert.location(), List.of()));
        }
        String others = registered.isEmpty() ? ""
                : " - 등록된 필터(" + registered.stream().map(RegisteredFilter::simpleClassName)
                .collect(Collectors.joining(", ")) + ")는 방어 목록에 없음";
        return List.of(evidence(Effect.RAISES, Strength.WEAK,
                "모듈 " + module + "에서 XSS 필터 등록 확인 안 됨 (web.xml·FilterRegistrationBean 확인)" + others,
                alert.location(), List.of()));
    }

    private static String patterns(RegisteredFilter filter) {
        if (filter.urlPatterns().isEmpty()) {
            return filter.scopeUnknown() ? "미확인" : "없음";
        }
        return String.join(", ", filter.urlPatterns()) + (filter.scopeUnknown() ? " (+ 미확인)" : "");
    }

    private static Evidence evidence(Effect effect, Strength strength, String summary, Location location,
                                     List<TraceStep> trace) {
        return new Evidence(Axis.DEFENSE, effect, strength, summary, location, ContextScope.PROJECT_CONFIG, trace);
    }
}
