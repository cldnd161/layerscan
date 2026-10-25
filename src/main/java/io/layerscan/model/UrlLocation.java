package io.layerscan.model;

import java.util.Objects;

/** URL 위치. 실제 응답을 근거로 쓰는 경우에 쓴다. */
public record UrlLocation(String url) implements Location {

    public UrlLocation {
        Objects.requireNonNull(url, "url");
        if (url.isBlank()) {
            throw new IllegalArgumentException("url이 비어 있다");
        }
    }

    @Override
    public String display() {
        return url;
    }
}
