package io.layerscan.detect.deploy;

import io.layerscan.detect.Detector;
import io.layerscan.index.DeployIndex;
import io.layerscan.index.DeployIndex.DeployFile;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Category;
import io.layerscan.model.FileLocation;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * DEP-001 배포 폴더의 위험 파일 (CWE-530). 파일 하나에 경고 하나.
 *
 * <p>10/14 결정에서 바뀐 점 (12/2 지시): 원본 옆의 {@code .gz}도 탐지한다. 외부 도구는 이 파일을 잡으므로,
 * 숨기지 않고 ⑤ 근거로 "왜 오탐인지"를 보여 준다 (트리아지 보조 도구).</p>
 */
public final class DangerousArtifactDetector implements Detector {

    public static final String SOURCE = "builtin:DEP-001";

    @Override
    public List<Alert> detect(ProjectIndex index) {
        DeployIndex deploy = index.deploy();
        if (!deploy.present()) {
            return List.of();
        }
        List<Alert> alerts = new ArrayList<>();
        for (DeployFile file : deploy.files()) {
            Optional<ArtifactKind> kind = ArtifactKind.classify(file.fileName());
            if (kind.isEmpty()) {
                continue;
            }
            alerts.add(new Alert("DEP-001:" + file.displayPath(), SOURCE, Category.ARTIFACT, "CWE-530",
                    FileLocation.of(file.displayPath()), message(kind.get(), file.fileName()),
                    moduleOf(index, deploy, file)));
        }
        return alerts;
    }

    static String message(ArtifactKind kind, String fileName) {
        List<String> hints = kind.nameHints(fileName);
        return kind.label() + (hints.isEmpty() ? "" : ", 파일명에 " + String.join("·", hints));
    }

    /** 배포 폴더가 --src 안에 있을 때만 모듈을 찾는다 (밖이면 소스 모듈과 연결할 근거가 없다). */
    private static String moduleOf(ProjectIndex index, DeployIndex deploy, DeployFile file) {
        if (index.srcRoot() == null || deploy.root() == null
                || !deploy.root().startsWith(index.srcRoot().toAbsolutePath().normalize())) {
            return null;
        }
        return index.modules().moduleOf(file.displayPath());
    }
}
