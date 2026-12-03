package io.layerscan.evidence;

import io.layerscan.index.DeployIndex;
import io.layerscan.index.DeployIndex.DeployFile;
import io.layerscan.index.NginxConfig;
import io.layerscan.index.NginxConfig.Directive;
import io.layerscan.index.NginxConfig.Location;
import io.layerscan.index.NginxConfig.Selection;
import io.layerscan.index.NginxConfig.Server;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * 축 ⑥ 통제 위치 (배포 파일, category = ARTIFACT만). 요청 URL({@code /} + 문서 루트 기준 상대 경로)로 nginx location을 골라
 * 그 파일이 외부에 서빙되는지 본다. 설정만 보므로 실제 응답은 확인하지 않는다 (RUN 계층은 MVP 이후).
 * <ul>
 *   <li>고른 location에 {@code deny all}, {@code return 4xx}, {@code internal} → LOWERS / STRONG</li>
 *   <li>고른 location에 {@code root}(location에 없으면 server·http에서 상속)가 있고 차단 없음 → RAISES / STRONG</li>
 *   <li>{@code alias}, {@code proxy_pass}, 그 밖의 {@code return}, 맞는 location 없음, 정규식 판단 불가,
 *       location 안의 중첩 블록 → UNKNOWN / WEAK</li>
 *   <li>{@code --nginx} 없음 → UNKNOWN / WEAK</li>
 *   <li>server 2개 이상 또는 {@code mime.types} 외 {@code include} → 위 결과를 WEAK로 낮추고 이유를 덧붙임</li>
 * </ul>
 */
public final class ServingControlCollector implements EvidenceCollector {

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        if (alert.category() != Category.ARTIFACT || !(alert.location() instanceof FileLocation location)) {
            return List.of();
        }
        DeployIndex deploy = index.deploy();
        Optional<DeployFile> file = deploy.byDisplayPath(location.path());
        if (file.isEmpty()) {
            return List.of();
        }
        NginxConfig nginx = deploy.nginx();
        if (nginx == null) {
            return List.of(unknown("웹서버 설정이 주어지지 않음", location));
        }
        FileLocation conf = FileLocation.of(nginx.path());
        if (nginx.error() != null) {
            return List.of(unknown("nginx 설정을 읽지 못해(" + nginx.error() + ") 서빙 여부를 정적으로 알 수 없음", conf));
        }
        if (nginx.servers().isEmpty()) {
            return List.of(unknown("http 안에 server 블록이 없어 서빙 여부를 정적으로 알 수 없음", conf));
        }

        Server server = nginx.servers().get(0);
        Evidence evidence = decide(nginx, server, file.get().url());
        // 강도를 낮추는 이유. 다른 줄의 위치는 요약이 아니라 trace에 둔다 (12/3 위치 정리).
        List<String> caveats = new ArrayList<>();
        List<TraceStep> trace = new ArrayList<>(evidence.trace());
        if (nginx.servers().size() > 1) {
            caveats.add("server 블록 " + nginx.servers().size() + "개 중 첫 번째만 봄");
        }
        for (Directive include : nginx.includes()) {
            caveats.add("include " + include.arg(0) + "를 읽지 않음");
            trace.add(new TraceStep(new FileLocation(nginx.path(), include.line()), include.text() + " (읽지 않음)"));
        }
        if (caveats.isEmpty()) {
            return List.of(evidence);
        }
        return List.of(new Evidence(Axis.CONTROL, evidence.effect(), Strength.WEAK,
                evidence.summary() + " - " + String.join(", ", caveats), evidence.location(), ContextScope.DEPLOY,
                trace));
    }

    /**
     * 근거 요약에는 위치를 넣지 않는다. 근거 위치(고른 location 줄)는 {@link Evidence#location()}에,
     * 상위 블록에서 상속한 지시어의 위치는 trace에 둔다. 소명 초안은 규칙표가 위치를 붙인다.
     */
    private static Evidence decide(NginxConfig nginx, Server server, String url) {
        Selection selection = NginxConfig.select(server, url);
        if (selection.undecidable() != null) {
            Location bad = selection.undecidable();
            return unknown(bad.head() + "의 정규식을 해석하지 못해(" + bad.regexError() + ") 서빙 여부를 정적으로 알 수 없음",
                    new FileLocation(nginx.path(), bad.line()));
        }
        Location location = selection.location();
        if (location == null) {
            return unknown("요청 URL " + url + "에 맞는 location이 없어 서빙 여부를 정적으로 알 수 없음",
                    new FileLocation(nginx.path(), server.line()));
        }
        FileLocation at = new FileLocation(nginx.path(), location.line());
        if (location.nestedBlock()) {
            return unknown(location.head() + " 안에 중첩 블록(location·if 등)이 있어 서빙 여부를 정적으로 알 수 없음", at);
        }

        Optional<Directive> block = location.first("internal");
        if (block.isEmpty()) {
            block = location.first("return").filter(r -> isClientError(r.arg(0)));
        }
        if (block.isEmpty()) {
            block = nginx.denyAll(server, location);
        }
        if (block.isPresent()) {
            return evidence(Effect.LOWERS, Strength.STRONG,
                    "nginx가 접근 차단 (" + body(location, block.get()) + ")", at, inherited(nginx, location, block.get()));
        }

        Optional<Directive> proxy = location.first("proxy_pass");
        if (proxy.isPresent()) {
            return unknown("proxy_pass(" + location.head() + ")로 서빙 여부를 정적으로 알 수 없음", at);
        }
        Optional<Directive> alias = location.first("alias");
        if (alias.isPresent()) {
            return unknown("alias(" + location.head() + ")로 서빙 여부를 정적으로 알 수 없음", at);
        }
        Optional<Directive> other = location.first("return");
        if (other.isPresent()) {
            return unknown(other.get().text().replace(";", "") + "(" + location.head()
                    + ")로 서빙 여부를 정적으로 알 수 없음", at);
        }
        Optional<Directive> root = nginx.effective("root", server, location);
        if (root.isPresent()) {
            return evidence(Effect.RAISES, Strength.STRONG,
                    "nginx가 정적 파일로 그대로 서빙 (" + body(location, root.get()) + ")", at,
                    inherited(nginx, location, root.get()));
        }
        return unknown("root가 없어(" + location.head() + ") 서빙 여부를 정적으로 알 수 없음", at);
    }

    /** "location /static/ { root …; }" 또는 상속이면 "location /static/ { } - root …;는 상위 블록에서 상속". */
    private static String body(Location location, Directive directive) {
        return location.directives().contains(directive)
                ? location.head() + " { " + directive.text() + " }"
                : location.head() + " { } - " + directive.text() + "는 상위 블록에서 상속";
    }

    /** 상위 블록에서 상속한 지시어면 그 위치를 trace 한 줄로. */
    private static List<TraceStep> inherited(NginxConfig nginx, Location location, Directive directive) {
        return location.directives().contains(directive) ? List.of()
                : List.of(new TraceStep(new FileLocation(nginx.path(), directive.line()), directive.text() + " (상속)"));
    }

    private static boolean isClientError(String code) {
        if (code == null || !code.matches("[0-9]{3}")) {
            return false;
        }
        return code.startsWith("4");
    }

    private static Evidence unknown(String summary, FileLocation location) {
        return evidence(Effect.UNKNOWN, Strength.WEAK, summary, location, List.of());
    }

    private static Evidence evidence(Effect effect, Strength strength, String summary, FileLocation location,
                                     List<TraceStep> trace) {
        return new Evidence(Axis.CONTROL, effect, strength, summary, location, ContextScope.DEPLOY, trace);
    }
}
