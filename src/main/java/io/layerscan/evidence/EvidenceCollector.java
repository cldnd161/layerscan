package io.layerscan.evidence;

import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Evidence;

import java.util.List;

/** 판단 축 하나에 대한 근거 수집기. 경고 하나를 보고 근거를 0개 이상 낸다. */
public interface EvidenceCollector {

    List<Evidence> collect(Alert alert, ProjectIndex index);
}
