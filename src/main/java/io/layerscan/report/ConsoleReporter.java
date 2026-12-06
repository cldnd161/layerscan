package io.layerscan.report;

import io.layerscan.model.Alert;
import io.layerscan.model.Disposition;
import io.layerscan.model.Evidence;
import io.layerscan.model.Judgment;
import io.layerscan.model.TraceStep;

import java.io.PrintStream;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** 판단 결과를 콘솔에 사람이 읽을 형태로 출력한다. */
public final class ConsoleReporter {

    public void report(List<Judgment> judgments, PrintStream out) {
        for (Judgment judgment : judgments) {
            out.print(format(judgment));
            Lines.blank(out);
        }
        Lines.line(out, summary(judgments));
    }

    /**
     * {@code --plain} (연구 비교 실험 A안: 기존 SAST처럼 목록만). 경고 위치·규칙·메시지만 쓰고
     * 처분·확신도·근거·trace·소명 초안·모듈은 쓰지 않는다. 요약 줄도 개수만. 순서는 {@link #report}와 같다.
     */
    public void reportPlain(List<Judgment> judgments, PrintStream out) {
        for (Judgment judgment : judgments) {
            out.print(formatPlain(judgment.alert()));
            Lines.blank(out);
        }
        Lines.line(out, plainSummary(judgments));
    }

    /** 예: "[CWE-79] XSS  a/view.jsp:9\n  CODE-002 메시지\n". CWE가 없으면 대괄호 부분을 뺀다. */
    String formatPlain(Alert alert) {
        StringBuilder sb = new StringBuilder();
        if (alert.cwe() != null) {
            sb.append('[').append(alert.cwe()).append("] ");
        }
        sb.append(alert.category()).append("  ").append(alert.location().display()).append('\n');
        sb.append("  ").append(ruleOf(alert.id())).append(' ').append(alert.message()).append('\n');
        return sb.toString();
    }

    /** 예: "경고 7건" (처분별 개수 없음). */
    String plainSummary(List<Judgment> judgments) {
        return "경고 " + judgments.size() + "건";
    }

    /** 판단 하나를 여러 줄 문자열로 만든다. 줄 끝은 '\n'으로 통일한다. */
    String format(Judgment judgment) {
        Alert alert = judgment.alert();
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(judgment.disposition()).append(" / ").append(judgment.confidence()).append("] ")
                .append(alert.category());
        if (alert.cwe() != null) {
            sb.append(' ').append(alert.cwe());
        }
        sb.append("  ").append(alert.location().display());
        if (alert.module() != null) {
            sb.append("  [모듈: ").append(alert.module()).append(']');
        }
        sb.append('\n');
        sb.append("  경고: ").append(ruleOf(alert.id())).append(" (").append(alert.source()).append(") ")
                .append(alert.message()).append('\n');
        sb.append("  처분: ").append(judgment.disposition().label()).append('\n');
        if (judgment.policyId() != null) {
            sb.append("  정책: ").append(judgment.policyId()).append('\n');
        }

        List<Evidence> evidences = judgment.evidences();
        if (evidences.isEmpty()) {
            sb.append("  근거: 없음\n");
        } else {
            sb.append("  근거 (").append(evidences.size()).append("):\n");
            for (Evidence evidence : evidences) {
                sb.append("    - ").append(evidence.axis().label())
                        .append(" | ").append(evidence.effect().label())
                        .append(" | ").append(evidence.strength().label())
                        .append(" | ").append(evidence.scope().label())
                        .append(": ").append(evidence.summary());
                // 근거 위치가 경고 위치와 같으면 첫 줄과 겹치므로 생략한다.
                if (!evidence.location().equals(alert.location())) {
                    sb.append("  @ ").append(evidence.location().display());
                }
                sb.append('\n');
                for (TraceStep step : evidence.trace()) {
                    sb.append("        → ").append(step.location().display())
                            .append("  ").append(step.note()).append('\n');
                }
            }
        }
        sb.append("  소명 초안: ").append(judgment.rationale()).append('\n');
        return sb.toString();
    }

    /**
     * 콘솔에는 경고 id의 규칙 부분만 보여 준다. 예: "CODE-001:경로:줄:이름" → "CODE-001".
     * 위치는 첫 줄에 이미 있다. id 전체는 SARIF·eval에서 쓴다.
     */
    static String ruleOf(String id) {
        int colon = id.indexOf(':');
        return colon > 0 ? id.substring(0, colon) : id;
    }

    /** 예: "경고 3건 - CONFIRMED 1, NEEDS_REVIEW 2" */
    String summary(List<Judgment> judgments) {
        Map<Disposition, Integer> counts = new EnumMap<>(Disposition.class);
        for (Judgment judgment : judgments) {
            counts.merge(judgment.disposition(), 1, Integer::sum);
        }
        StringBuilder sb = new StringBuilder("경고 ").append(judgments.size()).append("건");
        String sep = " - ";
        for (Map.Entry<Disposition, Integer> entry : counts.entrySet()) {
            sb.append(sep).append(entry.getKey()).append(' ').append(entry.getValue());
            sep = ", ";
        }
        return sb.toString();
    }
}
