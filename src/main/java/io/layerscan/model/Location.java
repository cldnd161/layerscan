package io.layerscan.model;

/** 경고나 근거가 가리키는 위치. 파일 또는 URL 둘 중 하나다. */
public sealed interface Location permits FileLocation, UrlLocation {

    /** 사람이 읽을 위치 문자열. */
    String display();
}
