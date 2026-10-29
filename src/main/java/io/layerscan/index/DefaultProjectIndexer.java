package io.layerscan.index;

import java.io.IOException;
import java.nio.file.Path;

/** Java 소스(JavaParser) + Mapper XML(SAX) + 모듈 판별을 묶어 색인을 만든다. */
public final class DefaultProjectIndexer implements ProjectIndexer {

    @Override
    public ProjectIndex index(Path srcRoot) throws IOException {
        Path root = srcRoot.toAbsolutePath().normalize();
        return new ProjectIndex(root, new JavaSourceIndexer().index(root), MapperXmlIndex.scan(root),
                new ModuleLocator(root));
    }
}
