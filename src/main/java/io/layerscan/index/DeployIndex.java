package io.layerscan.index;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * {@code --deploy} 폴더(웹서버 문서 루트로 보는 폴더)의 파일 목록과, 그 문서 루트를 서빙하는 nginx 설정.
 *
 * <p>문서 루트 기준 상대 경로가 곧 요청 URL이다 ({@code static/a.zip} → {@code /static/a.zip}).
 * 디렉터리는 따라 내려가되 심볼릭 링크는 따라가지 않고 목록에도 넣지 않는다.</p>
 *
 * @param root   문서 루트 (절대 경로). 배포 폴더가 없으면 null
 * @param prefix 경고 경로 앞에 붙일 부분: {@code --src} 안이면 src 기준 상대 경로, 아니면 폴더 이름
 * @param nginx  {@code --nginx} 설정. 없으면 null
 */
public record DeployIndex(Path root, String prefix, List<DeployFile> files, NginxConfig nginx) {

    public DeployIndex {
        files = List.copyOf(files);
    }

    /**
     * 배포 파일 하나.
     *
     * @param relativePath 문서 루트 기준 상대 경로 ('/' 구분)
     * @param displayPath  경고 위치에 쓸 경로 (정답표와 같은 형식)
     */
    public record DeployFile(String relativePath, long size, String displayPath) {

        /** 요청 URL 경로. */
        public String url() {
            return "/" + relativePath;
        }

        public String fileName() {
            int slash = relativePath.lastIndexOf('/');
            return slash < 0 ? relativePath : relativePath.substring(slash + 1);
        }

        /** 같은 폴더의 다른 파일 상대 경로. */
        public String sibling(String name) {
            int slash = relativePath.lastIndexOf('/');
            return slash < 0 ? name : relativePath.substring(0, slash + 1) + name;
        }
    }

    public static DeployIndex empty() {
        return new DeployIndex(null, "", List.of(), null);
    }

    /** {@code --deploy}가 주어졌는가. */
    public boolean present() {
        return root != null;
    }

    /**
     * @param srcRoot {@code --src}. 없으면 null
     */
    public static DeployIndex scan(Path deployRoot, Path srcRoot) throws IOException {
        Path root = deployRoot.toAbsolutePath().normalize();
        String prefix = displayPrefix(root, srcRoot);
        List<DeployFile> files = new ArrayList<>();
        // 기본 옵션(FOLLOW_LINKS 없음): 링크된 디렉터리로 내려가지 않는다. 링크 파일은 isRegularFile()이 false라 빠진다.
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (attrs.isRegularFile()) {
                    String relative = RelativePaths.relative(root, file);
                    files.add(new DeployFile(relative, attrs.size(),
                            prefix.isEmpty() ? relative : prefix + "/" + relative));
                }
                return FileVisitResult.CONTINUE;
            }
        });
        files.sort(Comparator.comparing(DeployFile::relativePath));
        return new DeployIndex(root, prefix, files, null);
    }

    public DeployIndex withNginx(NginxConfig config) {
        return new DeployIndex(root, prefix, files, config);
    }

    /** 경고 위치 경로로 파일을 찾는다. */
    public Optional<DeployFile> byDisplayPath(String displayPath) {
        return files.stream().filter(f -> f.displayPath().equals(displayPath)).findFirst();
    }

    public boolean contains(String relativePath) {
        return files.stream().anyMatch(f -> f.relativePath().equals(relativePath));
    }

    /**
     * 표시용 경로: {@code --src} 안이면 src 기준 상대 경로, 아니면 바로 위 폴더 이름 + 파일 이름.
     * nginx 설정 파일 경로 표시에도 쓴다.
     */
    public static String displayPath(Path file, Path srcRoot) {
        Path absolute = file.toAbsolutePath().normalize();
        if (srcRoot != null) {
            Path src = srcRoot.toAbsolutePath().normalize();
            if (absolute.startsWith(src) && !absolute.equals(src)) {
                return RelativePaths.relative(src, absolute);
            }
        }
        Path parent = absolute.getParent();
        String name = String.valueOf(absolute.getFileName());
        return parent == null || parent.getFileName() == null ? name : parent.getFileName() + "/" + name;
    }

    private static String displayPrefix(Path root, Path srcRoot) {
        if (srcRoot != null) {
            Path src = srcRoot.toAbsolutePath().normalize();
            if (root.startsWith(src)) {
                return RelativePaths.relative(src, root);
            }
        }
        return root.getFileName() == null ? "" : root.getFileName().toString();
    }
}
