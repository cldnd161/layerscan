package io.layerscan.index;

import java.io.IOException;
import java.nio.file.Path;

/**
 * --src 폴더를 읽어 색인을 만든다.
 * 실제 구현({@link DefaultProjectIndexer})은 JavaParser를 쓰므로, 나머지 코드는 이 인터페이스에만 기대게 한다.
 */
@FunctionalInterface
public interface ProjectIndexer {

    ProjectIndex index(Path srcRoot) throws IOException;
}
