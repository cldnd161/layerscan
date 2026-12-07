package io.layerscan.report;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 본 출력(Lines.line)과 picocli 도움말 작성기(Lines.writer)가 같은 문자셋·같은 줄 끝을 쓰는지 본다 (12/7 P5-c).
 * 한국어 Windows 콘솔의 System.out은 MS949로 인코딩하고 Charset.defaultCharset()는 UTF-8이다.
 */
class LinesTest {

    private static final Charset MS949 = Charset.forName("MS949");
    private static final String HELP = "      --src=<dir>      소스 코드 디렉터리\r\n      --import=<sarif> 외부 도구 SARIF 결과 (0.1.0에서는 지원하지 않음)\r\n";

    private static byte[] viaWriter(Charset charset, String text) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintWriter writer = Lines.writer(new PrintStream(bytes, true, charset));
        writer.print(text);
        writer.flush();
        return bytes.toByteArray();
    }

    private static byte[] viaLine(Charset charset, String text) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        Lines.line(new PrintStream(bytes, true, charset), text);
        return bytes.toByteArray();
    }

    @Test
    void 도움말_한글은_스트림_문자셋으로_쓰여_같은_문자셋으로_되돌리면_원문과_같다() {
        String expected = HELP.replace("\r", "");

        for (Charset charset : new Charset[] {MS949, StandardCharsets.UTF_8}) {
            assertThat(new String(viaWriter(charset, HELP), charset)).isEqualTo(expected);
        }
    }

    @Test
    void 함정_도움말과_본_출력은_같은_스트림의_같은_문자셋을_쓴다_기본_문자셋이_아니다() {
        PrintStream console = new PrintStream(new ByteArrayOutputStream(), true, MS949);
        String text = "실행 오류: 정답표 CSV";

        // 문자셋은 스트림 자신의 것 (새로 만들거나 추측하지 않음)
        assertThat(Lines.charset(console)).isSameAs(console.charset());
        // 같은 줄을 본 출력 경로와 도움말 경로로 쓰면 바이트가 같다
        assertThat(viaWriter(MS949, text + "\n")).isEqualTo(viaLine(MS949, text));
        // 함정: UTF-8(JDK 18 이후 기본 문자셋)로 쓴 바이트와는 달라야 한다. 같으면 콘솔에서 깨진다
        assertThat(viaWriter(MS949, text + "\n")).isNotEqualTo((text + "\n").getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void 작성기의_println_printf_줄_끝은_CR_없이_LF다() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintWriter writer = Lines.writer(new PrintStream(bytes, true, StandardCharsets.UTF_8));

        writer.println("사용법");
        writer.printf("옵션%n");
        writer.write('\r');
        writer.write("끝\r\n".toCharArray(), 0, 3);
        writer.flush();

        assertThat(bytes.toString(StandardCharsets.UTF_8)).isEqualTo("사용법\n옵션\n끝\n");
    }
}
