package io.layerscan.model;

import java.util.Objects;

/**
 * 파일 위치. 경로 구분자는 OS와 상관없이 '/'로 맞춘다.
 * line이 0이면 줄 정보가 없다는 뜻이다 (예: 배포 폴더의 파일 자체가 문제인 경우).
 */
public record FileLocation(String path, int line) implements Location {

    public FileLocation {
        Objects.requireNonNull(path, "path");
        if (path.isBlank()) {
            throw new IllegalArgumentException("path가 비어 있다");
        }
        if (line < 0) {
            throw new IllegalArgumentException("line은 0 이상이어야 한다: " + line);
        }
        path = path.replace('\\', '/');
    }

    /** 줄 정보가 없는 파일 위치. */
    public static FileLocation of(String path) {
        return new FileLocation(path, 0);
    }

    @Override
    public String display() {
        return line > 0 ? path + ":" + line : path;
    }
}
