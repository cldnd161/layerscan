package io.layerscan.index;

import java.nio.file.Path;
import java.util.List;

/**
 * 탐지기·수집기가 함께 쓰는 프로젝트 색인 묶음.
 *
 * @param srcRoot {@code --src}. {@code --deploy}만 주어지면 null
 * @param deploy  {@code --deploy} 색인. 주어지지 않으면 {@link DeployIndex#empty()}
 */
public record ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules,
                           JspIndex jsps, FilterIndex filters, DeployIndex deploy) {

    /** 배포 색인이 없는 경우 (--src만). */
    public ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules,
                        JspIndex jsps, FilterIndex filters) {
        this(srcRoot, sources, mappers, modules, jsps, filters, DeployIndex.empty());
    }

    /** JSP·필터 색인이 필요 없는 경우 (JSP 없는 테스트 등). */
    public ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules) {
        this(srcRoot, sources, mappers, modules, JspIndex.empty(), FilterIndex.empty());
    }

    /** 필터 색인이 필요 없는 경우. */
    public ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules,
                        JspIndex jsps) {
        this(srcRoot, sources, mappers, modules, jsps, FilterIndex.empty());
    }

    /** {@code --src} 없이 {@code --deploy}만 주어졌을 때: 소스 색인은 모두 비어 있다. */
    public static ProjectIndex deployOnly(DeployIndex deploy) {
        Path root = deploy.root();
        return new ProjectIndex(null, SourceIndex.empty(), new MapperXmlIndex(List.of(), List.of(), 0, List.of()),
                new ModuleLocator(root), JspIndex.empty(), FilterIndex.empty(), deploy);
    }

    public ProjectIndex withDeploy(DeployIndex deployIndex) {
        return new ProjectIndex(srcRoot, sources, mappers, modules, jsps, filters, deployIndex);
    }
}
