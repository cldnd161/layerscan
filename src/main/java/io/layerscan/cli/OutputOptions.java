package io.layerscan.cli;

import java.nio.file.Path;
import java.util.Objects;

/**
 * scan 결과를 어떻게 쓸지 (12/3 P5-a).
 *
 * @param format 콘솔(기본) 또는 SARIF
 * @param plain  {@code --plain}: 판정(처분·확신도·근거·소명)을 보여 주지 않는다. 종료 코드는 그대로다.
 * @param output 결과 파일. null이면 표준 출력.
 */
public record OutputOptions(Format format, boolean plain, Path output) {

    public enum Format { CONSOLE, SARIF }

    /** 지금까지와 같은 출력: 콘솔, 근거 리포트, 표준 출력. */
    public static final OutputOptions DEFAULT = new OutputOptions(Format.CONSOLE, false, null);

    public OutputOptions {
        Objects.requireNonNull(format, "format");
    }
}
