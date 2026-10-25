package io.layerscan.cli;

import java.nio.file.Path;

/**
 * scan 명령의 입력. 지정하지 않은 항목은 null이다.
 *
 * @param target 실행 중인 샘플 앱 주소. localhost 제한은 RuntimeProbe가 강제한다.
 */
public record ScanInputs(Path src, Path deploy, Path nginx, String target, Path importFile) {

    /** 입력이 하나도 없으면 true. */
    public boolean isEmpty() {
        return src == null && deploy == null && nginx == null && target == null && importFile == null;
    }
}
