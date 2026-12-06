package io.layerscan.eval;

import io.layerscan.eval.GroundTruth.Row;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** 정답표 CSV 읽기 (12/4 P5-b). */
class GroundTruthTest {

    private static final String H = GroundTruth.HEADER + "\n";

    @Test
    void 헤더_10열_줄_없음_URL_행을_읽는다() throws Exception {
        GroundTruth truth = GroundTruth.parse(H
                + "1,vuln,a/BoardMapper.xml,15,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,요청 값\n"
                + "5,safe,deploy/x.zip,-,DEP-001,ARTIFACT,CWE-530,CONTROLLED_ELSEWHERE,CONTROL,차단\n"
                + "6,vuln,http://localhost:8081/login,-,RUN-002,EXPOSURE,CWE-204,CONFIRMED,CONTROL,응답\n");

        assertThat(truth.rows()).hasSize(3);
        Row first = truth.rows().get(0);
        assertThat(first.setId()).isEqualTo("1");
        assertThat(first.variant()).isEqualTo("vuln");
        assertThat(first.file()).isEqualTo("a/BoardMapper.xml");
        assertThat(first.line()).isEqualTo(15);
        assertThat(first.ruleHint()).isEqualTo("CODE-001");
        assertThat(first.category()).isEqualTo("SQLI");
        assertThat(first.cwe()).isEqualTo("CWE-89");
        assertThat(first.expected()).isEqualTo("CONFIRMED");
        assertThat(first.decisiveAxis()).isEqualTo("INPUT_SOURCE");
        assertThat(first.note()).isEqualTo("요청 값");
        assertThat(first.csvLine()).isEqualTo(2);
        assertThat(first.display()).isEqualTo("a/BoardMapper.xml:15");

        Row zip = truth.rows().get(1);
        assertThat(zip.line()).isZero();
        assertThat(zip.display()).isEqualTo("deploy/x.zip");
        assertThat(zip.isUrl()).isFalse();
        assertThat(truth.rows().get(2).isUrl()).isTrue();
    }

    @Test
    void 함정_note_안의_쉼표와_따옴표_필드() throws Exception {
        GroundTruth truth = GroundTruth.parse(H
                + "1,vuln,a.xml,8,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,값은 7,30,365 중 하나 (화면만)\n"
                + "2,safe,\"b, c.jsp\",3,CODE-002,XSS,CWE-79,LIKELY_FALSE_POSITIVE,OUTPUT_CONTEXT,\"따옴표 \"\"안\"\", 쉼표\"\n"
                + "5,safe,x.zip,-,DEP-001,ARTIFACT,CWE-530,CONTROLLED_ELSEWHERE,CONTROL,location ~* \\.(zip|bak)$ { deny all; }\n");

        assertThat(truth.rows()).extracting(Row::note).containsExactly(
                "값은 7,30,365 중 하나 (화면만)", "따옴표 \"안\", 쉼표", "location ~* \\.(zip|bak)$ { deny all; }");
        assertThat(truth.rows().get(1).file()).isEqualTo("b, c.jsp");
    }

    @Test
    void 함정_빈_줄_끝_줄바꿈_CRLF_BOM은_문제가_아니다() throws Exception {
        GroundTruth truth = GroundTruth.parse("﻿" + GroundTruth.HEADER + "\r\n\r\n"
                + "1,vuln,a.xml,8,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,메모\r\n\r\n\r\n");

        assertThat(truth.rows()).hasSize(1);
        assertThat(truth.rows().get(0).note()).isEqualTo("메모");
        assertThat(truth.rows().get(0).csvLine()).isEqualTo(3);
    }

    @Test
    void 열이_모자라면_줄_번호와_함께_형식_오류() {
        assertThatThrownBy(() -> GroundTruth.parse(H + "1,vuln,a.xml,8,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE\n"))
                .isInstanceOf(GroundTruth.FormatException.class).hasMessageContaining("2번째 줄").hasMessageContaining("9개");
    }

    @Test
    void 헤더가_다르거나_줄이_숫자가_아니거나_따옴표가_안_닫히면_형식_오류() {
        assertThatThrownBy(() -> GroundTruth.parse("set,variant,file\n"))
                .isInstanceOf(GroundTruth.FormatException.class).hasMessageContaining("헤더");
        assertThatThrownBy(() -> GroundTruth.parse(""))
                .isInstanceOf(GroundTruth.FormatException.class);
        assertThatThrownBy(() -> GroundTruth.parse(H + "1,vuln,a.xml,여덟,CODE-001,SQLI,CWE-89,CONFIRMED,X,n\n"))
                .isInstanceOf(GroundTruth.FormatException.class).hasMessageContaining("line");
        assertThatThrownBy(() -> GroundTruth.parse(H + "1,vuln,a.xml,0,CODE-001,SQLI,CWE-89,CONFIRMED,X,n\n"))
                .isInstanceOf(GroundTruth.FormatException.class);
        assertThatThrownBy(() -> GroundTruth.parse(H + "1,vuln,\"a.xml,8,CODE-001,SQLI,CWE-89,CONFIRMED,X,n\n"))
                .isInstanceOf(GroundTruth.FormatException.class).hasMessageContaining("따옴표");
    }

    @Test
    void 샘플_정답표는_28행이고_note의_쉼표가_깨지지_않는다() throws Exception {
        GroundTruth truth = GroundTruth.read(Path.of("samples/vuln-groupware/ground-truth.csv"));

        assertThat(truth.rows()).hasSize(28);
        assertThat(truth.rows()).allSatisfy(r -> assertThat(r.decisiveAxis()).doesNotContain(" "));
        Row hardenedZip = truth.rows().stream().filter(r -> r.file().equals("deploy/hardened/static/backup_20240115.zip"))
                .findFirst().orElseThrow();
        assertThat(hardenedZip.note()).contains("location ~* \\.(zip|bak|sql|old|orig)$ { deny all; }");
        Row set1 = truth.rows().get(0);
        assertThat(set1.note()).contains("선택 상자(7/30/365)");
    }
}
