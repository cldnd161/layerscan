package io.layerscan.eval;

import io.layerscan.index.DeployIndex;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Location;
import io.layerscan.model.UrlLocation;

import java.nio.file.Path;
import java.util.Optional;

/**
 * 경고 위치와 정답표 경로를 같은 기준으로 맞춘다 (12/4 P5-b).
 *
 * <p>기준은 <b>정답표 파일이 있는 폴더</b>다. 정답표 경로는 그 폴더 기준 상대 경로이고, 경고 위치는
 * 소스 경고면 {@code --src} 기준, 배포 경고면 배포 폴더 표시 경로라서, 둘 다 절대 경로로 바꾼 뒤 정답표 폴더 기준으로
 * 다시 상대 경로를 만든다. 그래서 {@code --deploy}가 {@code --src} 밖에 있거나 {@code --deploy}만 줘도 맞는다.</p>
 *
 * @param truthDir 정답표 파일이 있는 폴더 (절대·정규화)
 * @param src      {@code --src} (절대·정규화). 없으면 null
 * @param deploy   배포 색인. 없으면 {@link DeployIndex#empty()}
 */
public record EvalPaths(Path truthDir, Path src, DeployIndex deploy) {

    public static EvalPaths of(Path truthFile, Path src, DeployIndex deploy) {
        Path dir = truthFile.toAbsolutePath().normalize().getParent();
        return new EvalPaths(dir, src == null ? null : src.toAbsolutePath().normalize(),
                deploy == null ? DeployIndex.empty() : deploy);
    }

    /** 경고 위치 → 정답표 기준 경로. URL은 그대로. */
    public String of(Location location) {
        return switch (location) {
            case UrlLocation url -> url.url();
            case FileLocation file -> relative(absolute(file.path()));
        };
    }

    /** {@code --src} 기준 상대 경로(색인의 경로) → 정답표 기준 경로. */
    public String ofSource(String srcRelative) {
        return src == null ? srcRelative : relative(src.resolve(srcRelative).normalize());
    }

    /**
     * 이번 실행이 이 행의 파일을 보았는가. 배포 규칙(DEP-) 행은 {@code --deploy} 폴더 아래여야 하고,
     * 소스 규칙(CODE-) 행은 {@code --src} 폴더 아래여야 한다. 예: legacy만 줬을 때 hardened 행은 보지 않음.
     */
    public boolean seen(GroundTruth.Row row) {
        if (row.isUrl()) {
            return false;
        }
        Path file = truthDir.resolve(row.file()).normalize();
        if (row.ruleHint().startsWith("DEP-")) {
            return deploy.present() && file.startsWith(deploy.root().toAbsolutePath().normalize());
        }
        return src != null && file.startsWith(src);
    }

    private Path absolute(String displayPath) {
        Optional<DeployIndex.DeployFile> deployed = deploy.present() ? deploy.byDisplayPath(displayPath) : Optional.empty();
        if (deployed.isPresent()) {
            return deploy.root().toAbsolutePath().resolve(deployed.get().relativePath()).normalize();
        }
        if (src != null) {
            return src.resolve(displayPath).normalize();
        }
        return Path.of(displayPath).toAbsolutePath().normalize();
    }

    /** 정답표 폴더 밖이면 맞을 수 없으므로 절대 경로를 그대로 둔다 ('/' 구분). */
    private String relative(Path absolute) {
        Path target = absolute.startsWith(truthDir) ? truthDir.relativize(absolute) : absolute;
        return target.toString().replace('\\', '/');
    }
}
