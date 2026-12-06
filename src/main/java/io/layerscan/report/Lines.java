package io.layerscan.report;

import java.io.PrintStream;

/**
 * 콘솔 출력의 줄 끝을 OS와 상관없이 '\n' 하나로 쓴다 (12/4 P5-b, P5-a 검수 질문 4).
 * {@code println}은 Windows에서 CRLF를 써서 본문의 '\n'과 섞이므로 쓰지 않는다.
 */
public final class Lines {

    private Lines() {
    }

    /** 한 줄을 쓰고 '\n'을 붙인다. */
    public static void line(PrintStream out, String text) {
        out.print(text);
        out.print('\n');
    }

    /** 빈 줄 하나. */
    public static void blank(PrintStream out) {
        out.print('\n');
    }
}
