package io.layerscan.evidence;

import io.layerscan.detect.deploy.ArtifactKind;
import io.layerscan.index.DeployIndex;
import io.layerscan.index.DeployIndex.DeployFile;
import io.layerscan.index.NginxConfig;
import io.layerscan.index.NginxConfig.Directive;
import io.layerscan.index.NginxConfig.Selection;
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

import java.util.List;
import java.util.Optional;

/**
 * 축 ⑤ 코드 소유 (배포 파일, category = ARTIFACT만). 파일이 어떤 성격의 산출물인지 본다.
 * <ul>
 *   <li>{@code .gz}이고 같은 폴더에 원본이 있음 → LOWERS / STRONG "원본 옆의 사전 압축본"
 *       (원본이 다시 위험 파일이면 이 행을 쓰지 않는다: {@code dump.sql.gz} 옆의 {@code dump.sql})</li>
 *   <li>고위험 확장자, 또는 압축 파일 + 파일명에 backup·bak·dump·db·날짜 → RAISES / STRONG</li>
 *   <li>그 밖의 압축 파일 → RAISES / WEAK</li>
 * </ul>
 */
public final class ArtifactOwnershipCollector implements EvidenceCollector {

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        if (alert.category() != Category.ARTIFACT || !(alert.location() instanceof FileLocation location)) {
            return List.of();
        }
        DeployIndex deploy = index.deploy();
        Optional<DeployFile> found = deploy.byDisplayPath(location.path());
        if (found.isEmpty()) {
            return List.of();
        }
        DeployFile file = found.get();
        Optional<ArtifactKind> kind = ArtifactKind.classify(file.fileName());
        if (kind.isEmpty()) {
            return List.of();
        }

        if (kind.get().extension().equals(".gz")) {
            String original = file.fileName().substring(0, file.fileName().length() - ".gz".length());
            if (!original.isEmpty() && deploy.contains(file.sibling(original))
                    && ArtifactKind.classify(original).isEmpty()) {
                Optional<Directive> gzip = gzipStatic(deploy.nginx(), "/" + file.sibling(original));
                String summary = "원본 " + original + " 옆의 사전 압축본"
                        + gzip.map(d -> " (nginx " + d.text().replace(";", "") + ")").orElse("");
                // gzip_static 위치는 근거 위치(이 파일)와 다르므로 요약이 아니라 trace에 둔다 (12/3 위치 정리).
                List<TraceStep> trace = gzip.map(d -> List.of(new TraceStep(
                        new FileLocation(deploy.nginx().path(), d.line()), d.text()))).orElse(List.of());
                return List.of(new Evidence(Axis.OWNERSHIP, Effect.LOWERS, Strength.STRONG, summary, location,
                        ContextScope.DEPLOY, trace));
            }
        }
        if (kind.get().highRisk()) {
            return List.of(evidence(Effect.RAISES, Strength.STRONG,
                    "백업·덤프 성격의 파일 (" + kind.get().label() + ")", location));
        }
        List<String> hints = kind.get().nameHints(file.fileName());
        if (!hints.isEmpty()) {
            return List.of(evidence(Effect.RAISES, Strength.STRONG,
                    "백업·덤프 성격의 파일 (파일명에 " + String.join("·", hints) + ")", location));
        }
        return List.of(evidence(Effect.RAISES, Strength.WEAK, "용도를 알 수 없는 압축 파일", location));
    }

    /** 원본 URL을 서빙하는 location에 적용되는 gzip_static on(또는 always) 지시어. */
    private static Optional<Directive> gzipStatic(NginxConfig nginx, String originalUrl) {
        if (nginx == null || nginx.error() != null || nginx.servers().isEmpty()) {
            return Optional.empty();
        }
        NginxConfig.Server server = nginx.servers().get(0);
        Selection selection = NginxConfig.select(server, originalUrl);
        return nginx.effective("gzip_static", server, selection.location())
                .filter(d -> !"off".equals(d.arg(0)));
    }

    private static Evidence evidence(Effect effect, Strength strength, String summary, FileLocation location) {
        return new Evidence(Axis.OWNERSHIP, effect, strength, summary, location, ContextScope.DEPLOY, List.of());
    }
}
