package io.layerscan.index;

import java.nio.file.Path;

/** 탐지기·수집기가 함께 쓰는 프로젝트 색인 묶음. */
public record ProjectIndex(Path srcRoot, SourceIndex sources, MapperXmlIndex mappers, ModuleLocator modules) {
}
