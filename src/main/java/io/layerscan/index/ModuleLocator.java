package io.layerscan.index;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * 모듈 판별. 파일에서 위로 올라가며 가장 가까운 build.gradle·build.gradle.kts·pom.xml이 있는 폴더를 찾는다.
 * 이름은 --src 기준 상대 경로다 (예: "module-a-mvc"). --src 자체가 그 폴더면 --src 폴더 이름을 쓴다.
 * 찾지 못하면 null이다.
 */
public final class ModuleLocator {

    private static final String[] BUILD_FILES = {"build.gradle", "build.gradle.kts", "pom.xml"};

    private final Path root;
    private final Map<Path, Optional<String>> cache = new HashMap<>();

    public ModuleLocator(Path srcRoot) {
        this.root = srcRoot.toAbsolutePath().normalize();
    }

    /** @param relativePath --src 기준 상대 경로 */
    public String moduleOf(String relativePath) {
        Path dir = root.resolve(relativePath).normalize().getParent();
        return dir == null ? null : lookup(dir).orElse(null);
    }

    private Optional<String> lookup(Path dir) {
        if (!dir.startsWith(root)) {
            return Optional.empty();
        }
        Optional<String> cached = cache.get(dir);
        if (cached != null) {
            return cached;
        }
        Optional<String> found;
        if (hasBuildFile(dir)) {
            String name = dir.equals(root)
                    ? String.valueOf(root.getFileName())
                    : RelativePaths.relative(root, dir);
            found = Optional.of(name);
        } else {
            Path parent = dir.getParent();
            found = (dir.equals(root) || parent == null) ? Optional.empty() : lookup(parent);
        }
        cache.put(dir, found);
        return found;
    }

    private static boolean hasBuildFile(Path dir) {
        for (String name : BUILD_FILES) {
            if (Files.isRegularFile(dir.resolve(name))) {
                return true;
            }
        }
        return false;
    }
}
