package io.layerscan.eval;

import io.layerscan.eval.Boundaries.Range;
import io.layerscan.eval.Evaluator.Outcome;
import io.layerscan.eval.Evaluator.Result;
import io.layerscan.index.DeployIndex;
import io.layerscan.model.Alert;
import io.layerscan.model.Axis;
import io.layerscan.model.Category;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Strength;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/** eval 매칭·판정 (12/4 P5-b). 정답표 폴더 = --src = "w" (가상 경로, 파일을 읽지 않음). */
class EvaluatorTest {

    private static final Path TRUTH = Path.of("w/ground-truth.csv");
    private static final Path SRC = Path.of("w");
    private static final EvalPaths PATHS = EvalPaths.of(TRUTH, SRC, null);
    private static final String MAPPER = "a/BoardMapper.xml";
    private static final String SERVICE = "a/BoardService.java";
    private static final String JSP = "a/view.jsp";

    private static GroundTruth truth(String... rows) throws Exception {
        return GroundTruth.parse(GroundTruth.HEADER + "\n" + String.join("\n", rows) + "\n");
    }

    private static Judgment judgment(Category category, String path, int line, Disposition disposition,
                                     Confidence confidence) {
        FileLocation at = new FileLocation(path, line);
        Alert alert = new Alert("R:" + path + ":" + line, "builtin:R", category, null, at, "메시지", null);
        Evidence e = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG, "근거", at, ContextScope.LINE,
                List.of());
        return new Judgment(alert, disposition, confidence, List.of(e), "소명", null);
    }

    private static Judgment judgment(Category category, String path, int line, Disposition disposition) {
        return judgment(category, path, line, disposition, Confidence.MEDIUM);
    }

    private static Result eval(GroundTruth truth, Boundaries boundaries, Judgment... judgments) throws Exception {
        return Evaluator.evaluate(truth, List.of(judgments), PATHS, boundaries);
    }

    @Test
    void 같은_파일_같은_줄이고_처분이_같으면_일치_확신도는_보지_않는다() throws Exception {
        Result r = eval(truth("1,vuln," + MAPPER + ",15,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,n"),
                Boundaries.none(), judgment(Category.SQLI, MAPPER, 15, Disposition.CONFIRMED, Confidence.LOW));

        assertThat(r.targets()).extracting(x -> x.outcome()).containsExactly(Outcome.MATCH);
        assertThat(r.count(Outcome.MATCH)).isEqualTo(1);
        assertThat(r.withAlert()).isEqualTo(1);
        assertThat(r.clean()).isTrue();
    }

    @Test
    void 미탐_오탐_불일치_경고_없음_정답표에_없는_경고를_하나씩_센다() throws Exception {
        GroundTruth truth = truth(
                "1,vuln," + MAPPER + ",15,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,미탐",
                "1,safe," + MAPPER + ",8,CODE-001,SQLI,CWE-89,LIKELY_FALSE_POSITIVE,INPUT_SOURCE,오탐",
                "2,vuln," + JSP + ",9,CODE-002,XSS,CWE-79,CONFIRMED,OUTPUT_CONTEXT,불일치",
                "2,safe," + JSP + ",20,CODE-002,XSS,CWE-79,LIKELY_FALSE_POSITIVE,OUTPUT_CONTEXT,경고 없음",
                "2,safe," + JSP + ",30,CODE-002,XSS,CWE-79,LIKELY_FALSE_POSITIVE,OUTPUT_CONTEXT,안전 행 불일치");
        Result r = eval(truth, Boundaries.none(),
                judgment(Category.SQLI, MAPPER, 8, Disposition.CONFIRMED),
                judgment(Category.XSS, JSP, 9, Disposition.NEEDS_REVIEW, Confidence.LOW),
                judgment(Category.XSS, JSP, 30, Disposition.NEEDS_REVIEW, Confidence.LOW),
                judgment(Category.XSS, JSP, 44, Disposition.CONFIRMED));

        assertThat(r.targets()).extracting(x -> x.row().note(), x -> x.outcome()).containsExactly(
                tuple("미탐", Outcome.MISS),
                tuple("오탐", Outcome.FALSE_POSITIVE),
                tuple("불일치", Outcome.MISMATCH),
                tuple("경고 없음", Outcome.NO_ALERT_SAFE),
                tuple("안전 행 불일치", Outcome.MISMATCH));    // 안전 행에 NEEDS_REVIEW는 오탐이 아니라 불일치
        assertThat(r.unmatched()).extracting(Evaluator.Unmatched::path).containsExactly(JSP + ":44");
        assertThat(r.withAlert()).isEqualTo(3);
        assertThat(r.clean()).isFalse();

        String text = EvalReport.format(r);
        assertThat(text).contains("정답표: 5행 (평가 대상 5 · 이번 실행에서 보지 않음 0 · MVP 범위 밖 0)\n")
                .contains("판정 일치 0/3 · 미탐 1 · 오탐 1 · 불일치 2 · 경고 없음(안전 행) 1 · 정답표에 없는 경고 1\n")
                .contains("[미탐]  1 vuln  " + MAPPER + ":15  (정답 CONFIRMED)\n")
                .contains("[오탐]  1 safe  " + MAPPER + ":8  CONFIRMED (정답 LIKELY_FALSE_POSITIVE)\n")
                .contains("[불일치]  2 vuln  " + JSP + ":9  NEEDS_REVIEW (정답 CONFIRMED)\n")
                .contains("[경고 없음]  2 safe  " + JSP + ":20  (정답 LIKELY_FALSE_POSITIVE)\n")
                .contains("[정답표에 없음]  R XSS  " + JSP + ":44  CONFIRMED\n")
                .doesNotContain("\r");
    }

    @Test
    void 같은_메서드_안이면_다른_줄도_맞고_가장_가까운_행에_붙으며_줄이_같은_경고가_우선() throws Exception {
        GroundTruth truth = truth(
                "1,vuln," + SERVICE + ",12,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,위",
                "1,vuln," + SERVICE + ",18,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,아래");
        Boundaries method = new Boundaries(List.of(new Range(SERVICE, 10, 20, "BoardService.search")));

        // 14는 12에 더 가깝다. 18 경고는 뒤에 오지만 1단계(같은 줄)가 먼저라 18 행을 가져간다
        Result r = eval(truth, method,
                judgment(Category.SQLI, SERVICE, 14, Disposition.CONFIRMED),
                judgment(Category.SQLI, SERVICE, 18, Disposition.CONFIRMED));

        assertThat(r.targets()).extracting(x -> x.row().note(), x -> x.alertPath())
                .containsExactly(tuple("위", SERVICE + ":14"), tuple("아래", SERVICE + ":18"));
        assertThat(EvalReport.format(r)).contains("[일치]  1 vuln  " + SERVICE + ":12  CONFIRMED  (경고 위치 "
                + SERVICE + ":14)\n");
        assertThat(r.clean()).isTrue();
    }

    @Test
    void 함정_경고_하나는_행_하나에만_붙는다() throws Exception {
        GroundTruth truth = truth(
                "1,vuln," + SERVICE + ",12,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,위",
                "1,vuln," + SERVICE + ",16,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,아래");
        Boundaries method = new Boundaries(List.of(new Range(SERVICE, 10, 20, "m")));

        // 14는 두 행과 거리가 같다 → 위쪽 행 하나에만. 아래 행은 미탐
        Result r = eval(truth, method, judgment(Category.SQLI, SERVICE, 14, Disposition.CONFIRMED));

        assertThat(r.targets()).extracting(x -> x.row().note(), x -> x.outcome())
                .containsExactly(tuple("위", Outcome.MATCH), tuple("아래", Outcome.MISS));
    }

    @Test
    void 함정_다른_메서드면_파일이_같아도_안_맞는다() throws Exception {
        GroundTruth truth = truth("1,vuln," + SERVICE + ",12,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,n");
        Boundaries two = new Boundaries(List.of(new Range(SERVICE, 10, 14, "a"), new Range(SERVICE, 16, 20, "b")));

        Result r = eval(truth, two, judgment(Category.SQLI, SERVICE, 18, Disposition.CONFIRMED));

        assertThat(r.count(Outcome.MISS)).isEqualTo(1);
        assertThat(r.unmatched()).hasSize(1);
        assertThat(r.boundaryMissing()).isEmpty();
    }

    @Test
    void Mapper_XML은_같은_SQL_요소_안이면_맞는다() throws Exception {
        GroundTruth truth = truth("1,vuln," + MAPPER + ",15,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,n");
        Boundaries select = new Boundaries(List.of(new Range(MAPPER, 12, 17, "select searchByTitle")));

        Result r = eval(truth, select, judgment(Category.SQLI, MAPPER, 16, Disposition.CONFIRMED));

        assertThat(r.count(Outcome.MATCH)).isEqualTo(1);
    }

    @Test
    void 함정_category가_다르면_위치가_같아도_안_맞고_JSP는_다른_줄이면_안_맞는다() throws Exception {
        GroundTruth truth = truth(
                "1,vuln," + MAPPER + ",15,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,sqli",
                "2,vuln," + JSP + ",9,CODE-002,XSS,CWE-79,CONFIRMED,OUTPUT_CONTEXT,jsp");
        // JSP에 경계를 줘도 쓰지 않는다
        Boundaries jsp = new Boundaries(List.of(new Range(JSP, 1, 50, "page")));

        Result r = eval(truth, jsp,
                judgment(Category.XSS, MAPPER, 15, Disposition.CONFIRMED),
                judgment(Category.XSS, JSP, 10, Disposition.CONFIRMED));

        assertThat(r.count(Outcome.MISS)).isEqualTo(2);
        assertThat(r.unmatched()).hasSize(2);
    }

    @Test
    void 경계_정보가_없으면_줄_일치만_쓰고_요약에_남긴다() throws Exception {
        GroundTruth truth = truth("1,vuln," + SERVICE + ",12,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,n");

        Result r = eval(truth, Boundaries.none(), judgment(Category.SQLI, SERVICE, 13, Disposition.CONFIRMED));

        assertThat(r.count(Outcome.MISS)).isEqualTo(1);
        assertThat(r.boundaryMissing()).containsExactly(SERVICE);
        assertThat(EvalReport.format(r)).contains("경계 정보 없음으로 줄 일치만 사용: " + SERVICE + "\n");
    }

    @Test
    void 줄이_없는_행은_경로만_같으면_맞는다() throws Exception {
        GroundTruth truth = truth("5,vuln,static/a.zip,-,DEP-001,ARTIFACT,CWE-530,CONFIRMED,CONTROL,n");
        EvalPaths paths = EvalPaths.of(TRUTH, SRC, new DeployIndex(Path.of("w/static").toAbsolutePath(), "static",
                List.of(new DeployIndex.DeployFile("a.zip", 1, "static/a.zip")), null));

        Result r = Evaluator.evaluate(truth, List.of(judgment(Category.ARTIFACT, "static/a.zip", 0,
                Disposition.CONFIRMED)), paths, Boundaries.none());

        assertThat(r.count(Outcome.MATCH)).isEqualTo(1);
        assertThat(EvalReport.format(r)).contains("[일치]  5 vuln  static/a.zip  CONFIRMED\n");
    }

    @Test
    void 함정_범위_밖_행만_있으면_깨끗하고_범위_밖_행에_맞는_경고는_정답표에_없는_경고가_아니다() throws Exception {
        GroundTruth truth = truth(
                "3,vuln,a/User.java,23,CODE-003,AUTHZ,CWE-639,CONFIRMED,INPUT_SOURCE,n",
                "7,safe,a/Att.java,47,-,RESOURCE,CWE-772,LIKELY_FALSE_POSITIVE,DEFENSE,n",
                "-,extra,a/jdbc.properties,4,-,OTHER,CWE-798,OUT_OF_SCOPE,-,n",
                "-,extra,a/BoardService.java,21,CODE-001,SQLI,CWE-89,OUT_OF_SCOPE,-,규칙이 있어도 OUT_OF_SCOPE면 범위 밖");

        Result r = eval(truth, Boundaries.none(), judgment(Category.AUTHZ, "a/User.java", 23, Disposition.CONFIRMED));

        assertThat(r.targets()).isEmpty();
        assertThat(r.outOfScope()).hasSize(4);
        assertThat(r.unmatched()).isEmpty();
        assertThat(r.clean()).isTrue();
        assertThat(EvalReport.format(r)).contains("MVP 범위 밖: CODE-003 1 · (rule 없음) 1 · OUT_OF_SCOPE 2\n")
                .contains("판정 일치 0/0 ·");
    }

    @Test
    void 함정_legacy만_주면_hardened_행은_미탐이_아니라_보지_않음() throws Exception {
        GroundTruth truth = truth(
                "5,vuln,deploy/legacy/static/b.zip,-,DEP-001,ARTIFACT,CWE-530,CONFIRMED,CONTROL,n",
                "5,safe,deploy/hardened/static/b.zip,-,DEP-001,ARTIFACT,CWE-530,CONTROLLED_ELSEWHERE,CONTROL,n",
                "5,safe,deploy/hardened/static/app.js.gz,-,DEP-001,ARTIFACT,CWE-530,LIKELY_FALSE_POSITIVE,OWNERSHIP,n",
                "1,vuln,a/BoardMapper.xml,15,CODE-001,SQLI,CWE-89,CONFIRMED,INPUT_SOURCE,n");
        // --deploy만 (src 없음): 표시 경로가 "legacy/…"여도 정답표 폴더 기준으로 맞춘다. 소스 행도 보지 않음
        DeployIndex legacy = new DeployIndex(Path.of("w/deploy/legacy").toAbsolutePath(), "legacy",
                List.of(new DeployIndex.DeployFile("static/b.zip", 1, "legacy/static/b.zip")), null);
        EvalPaths paths = EvalPaths.of(TRUTH, null, legacy);

        Result r = Evaluator.evaluate(truth, List.of(judgment(Category.ARTIFACT, "legacy/static/b.zip", 0,
                Disposition.CONFIRMED)), paths, Boundaries.none());

        assertThat(r.targets()).extracting(x -> x.row().file(), x -> x.outcome())
                .containsExactly(tuple("deploy/legacy/static/b.zip", Outcome.MATCH));
        assertThat(r.notSeen()).extracting(GroundTruth.Row::file).containsExactly(
                "deploy/hardened/static/b.zip", "deploy/hardened/static/app.js.gz", "a/BoardMapper.xml");
        assertThat(r.count(Outcome.MISS)).isZero();
        assertThat(r.clean()).isTrue();
        assertThat(EvalReport.format(r)).contains("이번 실행에서 보지 않음: deploy/hardened/… 2 · a/BoardMapper.xml 1\n");
    }

    @Test
    void 평가_대상_행의_variant나_expected가_틀리면_형식_오류() {
        assertThatThrownBy(() -> eval(truth("1,maybe," + MAPPER + ",15,CODE-001,SQLI,CWE-89,CONFIRMED,X,n"),
                Boundaries.none())).isInstanceOf(GroundTruth.FormatException.class).hasMessageContaining("variant");
        assertThatThrownBy(() -> eval(truth("1,vuln," + MAPPER + ",15,CODE-001,SQLI,CWE-89,TRUE_POSITIVE,X,n"),
                Boundaries.none())).isInstanceOf(GroundTruth.FormatException.class).hasMessageContaining("expected");
    }
}
