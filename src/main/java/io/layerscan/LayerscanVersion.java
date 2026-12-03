package io.layerscan;

/**
 * 도구 버전. build.gradle.kts의 {@code version}과 같아야 한다 (LayerscanVersionTest가 확인한다).
 * SARIF {@code tool.driver.version}과 {@code --version}이 같이 쓴다.
 */
public final class LayerscanVersion {

    public static final String VALUE = "0.1.0-SNAPSHOT";

    private LayerscanVersion() {
    }
}
