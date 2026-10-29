package io.layerscan.detect;

import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;

import java.util.List;

/** 내장 탐지기. 색인을 보고 경고를 낸다. */
public interface Detector {

    List<Alert> detect(ProjectIndex index);
}
