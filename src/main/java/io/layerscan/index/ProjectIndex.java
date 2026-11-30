package io.layerscan.index;

import java.nio.file.Path;

/** 탐지기·수집기가 함께 쓰는 프로젝트 색인 묶음. */
public record ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules,
                           JspIndex jsps, FilterIndex filters) {

    /** JSP·필터 색인이 필요 없는 경우 (JSP 없는 테스트 등). */
    public ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules) {
        this(srcRoot, sources, mappers, modules, JspIndex.empty(), FilterIndex.empty());
    }

    /** 필터 색인이 필요 없는 경우. */
    public ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules,
                        JspIndex jsps) {
        this(srcRoot, sources, mappers, modules, jsps, FilterIndex.empty());
    }
}
