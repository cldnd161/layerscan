package io.layerscan.index;

import java.nio.file.Path;

/** 경로 규칙: 모든 위치는 --src 기준 상대 경로, 구분자는 '/'. */
public final class RelativePaths {

    private RelativePaths() {
    }

    public static String relative(Path root, Path file) {
        return root.relativize(file.toAbsolutePath().normalize()).toString().replace('\\', '/');
    }

    /** 상대 경로가 .git 폴더 안이면 true. 색인에서 뺀다. */
    static boolean isUnderGit(String relativePath) {
        return relativePath.startsWith(".git/") || relativePath.contains("/.git/");
    }
}
