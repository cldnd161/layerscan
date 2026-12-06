package io.layerscan.eval;

import io.layerscan.eval.Evaluator.Outcome;
import io.layerscan.eval.Evaluator.Result;
import io.layerscan.eval.Evaluator.RowResult;
import io.layerscan.eval.Evaluator.Unmatched;
import io.layerscan.eval.GroundTruth.Row;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * eval 결과를 콘솔 문자열로 (12/4 P5-b). 줄 끝은 '\n'.
 *
 * <pre>
 * 정답표: 28행 (평가 대상 9 · 이번 실행에서 보지 않음 3 · MVP 범위 밖 16)
 * 판정 일치 7/7 · 미탐 0 · 오탐 0 · 불일치 0 · 경고 없음(안전 행) 2 · 정답표에 없는 경고 0
 *
 * [일치]  1 vuln  module-a-mvc/src/main/resources/mapper/BoardMapper.xml:15  CONFIRMED
 * [경고 없음]  2 safe  module-a-mvc/…/NoticeController.java:38  (정답 LIKELY_FALSE_POSITIVE)
 *
 * MVP 범위 밖: CODE-003 2 · CODE-004 2 · DEP-003 1 · RUN-002 2 · (rule 없음) 6 · OUT_OF_SCOPE 3
 * 이번 실행에서 보지 않음: deploy/hardened/… 2 · deploy/legacy/… 1
 * </pre>
 */
public final class EvalReport {

    private EvalReport() {
    }

    public static String format(Result result) {
        StringBuilder sb = new StringBuilder();
        sb.append("정답표: ").append(result.totalRows()).append("행 (평가 대상 ").append(result.targets().size())
                .append(" · 이번 실행에서 보지 않음 ").append(result.notSeen().size())
                .append(" · MVP 범위 밖 ").append(result.outOfScope().size()).append(")\n");
        sb.append("판정 일치 ").append(result.count(Outcome.MATCH)).append('/').append(result.withAlert())
                .append(" · 미탐 ").append(result.count(Outcome.MISS))
                .append(" · 오탐 ").append(result.count(Outcome.FALSE_POSITIVE))
                .append(" · 불일치 ").append(result.count(Outcome.MISMATCH))
                .append(" · 경고 없음(안전 행) ").append(result.count(Outcome.NO_ALERT_SAFE))
                .append(" · 정답표에 없는 경고 ").append(result.unmatched().size()).append('\n');

        if (!result.targets().isEmpty() || !result.unmatched().isEmpty()) {
            sb.append('\n');
        }
        for (RowResult r : result.targets()) {
            sb.append(rowLine(r)).append('\n');
        }
        for (Unmatched u : result.unmatched()) {
            sb.append("[정답표에 없음]  ").append(ruleOf(u.judgment().alert().id())).append(' ')
                    .append(u.judgment().alert().category()).append("  ").append(u.path()).append("  ")
                    .append(u.judgment().disposition()).append('\n');
        }

        List<String> tail = new ArrayList<>();
        if (!result.outOfScope().isEmpty()) {
            tail.add("MVP 범위 밖: " + outOfScopeCounts(result.outOfScope()));
        }
        if (!result.notSeen().isEmpty()) {
            tail.add("이번 실행에서 보지 않음: " + notSeenCounts(result.notSeen()));
        }
        if (!result.boundaryMissing().isEmpty()) {
            tail.add("경계 정보 없음으로 줄 일치만 사용: " + String.join(", ", result.boundaryMissing()));
        }
        if (!tail.isEmpty()) {
            sb.append('\n');
            tail.forEach(t -> sb.append(t).append('\n'));
        }
        return sb.toString();
    }

    /** 예: "[불일치]  1 vuln  a/BoardMapper.xml:15  NEEDS_REVIEW (정답 CONFIRMED)". 다른 줄에서 맞았으면 경고 위치를 덧붙임. */
    static String rowLine(RowResult r) {
        Row row = r.row();
        StringBuilder sb = new StringBuilder("[").append(r.outcome().label()).append("]  ")
                .append(row.setId()).append(' ').append(row.variant()).append("  ").append(row.display());
        if (r.judgment() == null) {
            sb.append("  (정답 ").append(row.expected()).append(')');
            return sb.toString();
        }
        sb.append("  ").append(r.judgment().disposition());
        if (r.outcome() != Outcome.MATCH) {
            sb.append(" (정답 ").append(row.expected()).append(')');
        }
        if (!r.alertPath().equals(row.display())) {
            sb.append("  (경고 위치 ").append(r.alertPath()).append(')');
        }
        return sb.toString();
    }

    /** 규칙별 개수 (처음 나온 순서), OUT_OF_SCOPE는 맨 뒤. rule이 "-"면 "(rule 없음)". */
    static String outOfScopeCounts(List<Row> rows) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        int outOfScope = 0;
        for (Row row : rows) {
            if (Evaluator.OUT_OF_SCOPE.equals(row.expected())) {
                outOfScope++;
            } else {
                counts.merge(row.ruleHint().equals("-") ? "(rule 없음)" : row.ruleHint(), 1, Integer::sum);
            }
        }
        if (outOfScope > 0) {
            counts.put(Evaluator.OUT_OF_SCOPE, outOfScope);
        }
        return join(counts);
    }

    /** 경로 앞 두 마디로 묶는다. 예: "deploy/hardened/… 2 · deploy/legacy/… 1" */
    static String notSeenCounts(List<Row> rows) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Row row : rows) {
            String[] parts = row.file().split("/");
            String key = parts.length > 2 ? parts[0] + "/" + parts[1] + "/…" : row.file();
            counts.merge(key, 1, Integer::sum);
        }
        return join(counts);
    }

    private static String join(Map<String, Integer> counts) {
        List<String> parts = new ArrayList<>();
        counts.forEach((k, v) -> parts.add(k + " " + v));
        return String.join(" · ", parts);
    }

    private static String ruleOf(String id) {
        int colon = id.indexOf(':');
        return colon > 0 ? id.substring(0, colon) : id;
    }
}
