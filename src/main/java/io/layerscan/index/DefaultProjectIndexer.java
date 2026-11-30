package io.layerscan.index;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Java 소스(JavaParser) + Mapper XML(SAX) + JSP 출력 지점 + 필터 등록(web.xml·FilterRegistrationBean)
 * + 모듈 판별을 묶어 색인을 만든다.
 */
public final class DefaultProjectIndexer implements ProjectIndexer {

    @Override
    public ProjectIndex index(Path srcRoot) throws IOException {
        Path root = srcRoot.toAbsolutePath().normalize();
        ModuleLocator modules = new ModuleLocator(root);
        FilterIndex filters = FilterIndex.scanWebXml(root).with(new BootFilterScanner().scan(root, modules));
        return new ProjectIndex(root, new JavaSourceIndexer().index(root), MapperXmlIndex.scan(root),
                modules, JspIndex.scan(root), filters);
    }
}
