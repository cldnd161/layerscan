package io.layerscan.evidence;

import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Strength;

import java.util.List;

/**
 * 축 ⑤ 코드 소유 (모든 유형). 경고 파일의 경로만 보고 판단한다.
 * <ul>
 *   <li>빌드 산출물·외부 코드 경로 → LOWERS / STRONG</li>
 *   <li>{@code src/test/} 아래 → LOWERS / WEAK (운영에 배포되지 않지만, 테스트에도 실제 비밀값 등이 있을 수 있어 약하게)</li>
 *   <li>{@code src/main/} 아래 → RAISES / WEAK</li>
 * </ul>
 * 파일이 아닌 위치(URL)는 이 축으로 판단하지 않는다.
 * 배포 파일 경고(ARTIFACT)는 {@link ArtifactOwnershipCollector}가 맡는다 (경로 규칙 "src/main/"이 맞지 않음).
 */
public final class OwnershipCollector implements EvidenceCollector {

    private static final List<String> NOT_OWN_SEGMENTS = List.of(
            "build/", "target/", "out/", "generated/", "node_modules/", "WEB-INF/lib/", ".gradle/");

    @Override
    public List<Evidence> collect(Alert alert, ProjectIndex index) {
        if (alert.category() == Category.ARTIFACT || !(alert.location() instanceof FileLocation location)) {
            return List.of();
        }
        String path = "/" + location.path();
        for (String segment : NOT_OWN_SEGMENTS) {
            if (path.contains("/" + segment)) {
                return List.of(evidence(Effect.LOWERS, Strength.STRONG,
                        "빌드 산출물·외부 코드 경로 (" + segment + ")", location));
            }
        }
        // 테스트 픽스처 안에 다시 src/main/이 있을 수 있으므로 src/main/보다 먼저 본다.
        if (path.contains("/src/test/")) {
            return List.of(evidence(Effect.LOWERS, Strength.WEAK, "테스트 코드 (운영 배포 대상 아님)", location));
        }
        if (path.contains("/src/main/")) {
            return List.of(evidence(Effect.RAISES, Strength.WEAK, "판단 대상인 자사 소스 (src/main/)", location));
        }
        return List.of(evidence(Effect.UNKNOWN, Strength.WEAK, "경로만으로는 자사 소스인지 알 수 없음", location));
    }

    private static Evidence evidence(Effect effect, Strength strength, String summary, FileLocation location) {
        return new Evidence(Axis.OWNERSHIP, effect, strength, summary, location, ContextScope.PROJECT_CONFIG,
                List.of());
    }
}
