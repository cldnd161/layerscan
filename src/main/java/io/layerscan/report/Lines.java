package io.layerscan.report;

import java.io.FilterWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.Writer;
import java.nio.charset.Charset;

/**
 * 콘솔 출력의 줄 끝을 OS와 상관없이 '\n' 하나로 쓴다 (12/4 P5-b, P5-a 검수 질문 4).
 * {@code println}은 Windows에서 CRLF를 써서 본문의 '\n'과 섞이므로 쓰지 않는다.
 *
 * <p>picocli 도움말·사용법 오류도 {@link #writer(PrintStream)}로 같은 스트림·같은 문자셋에 쓴다 (12/7 P5-c).
 * JDK 19 이후 {@code System.out}은 {@code stdout.encoding}(콘솔 코드 페이지, 예: MS949)으로 인코딩하지만
 * {@code Charset.defaultCharset()}는 UTF-8이다. 기본 문자셋으로 만든 작성기는 콘솔에서 한글이 깨진다.</p>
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

    /**
     * {@link #line}이 쓰는 문자셋. 스트림 자신의 문자셋이다 (새로 추측하지 않는다).
     * System.out이면 JVM이 정한 stdout.encoding이다.
     */
    public static Charset charset(PrintStream out) {
        return out.charset();
    }

    /**
     * 같은 스트림에 같은 문자셋으로 쓰는 작성기 (picocli setOut·setErr용).
     * '\r'은 버려서 줄 끝을 '\n'으로 맞춘다 (picocli의 %n·println은 플랫폼 줄 끝을 쓴다).
     * print 뒤에는 flush가 필요하다 (println·printf·format만 자동 flush).
     */
    public static PrintWriter writer(PrintStream out) {
        return new PrintWriter(new LfOnly(new OutputStreamWriter(out, charset(out))), true);
    }

    /** '\r'을 버리는 작성기. 콘솔 출력에는 '\r' 단독 줄 끝이 없으므로 CRLF → LF와 같다. */
    private static final class LfOnly extends FilterWriter {

        LfOnly(Writer out) {
            super(out);
        }

        @Override
        public void write(int c) throws IOException {
            if (c != '\r') {
                out.write(c);
            }
        }

        @Override
        public void write(char[] buf, int off, int len) throws IOException {
            int start = off;
            int end = off + len;
            for (int i = off; i < end; i++) {
                if (buf[i] == '\r') {
                    out.write(buf, start, i - start);
                    start = i + 1;
                }
            }
            out.write(buf, start, end - start);
        }

        @Override
        public void write(String str, int off, int len) throws IOException {
            write(str.toCharArray(), off, len);
        }
    }
}
