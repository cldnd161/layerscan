package io.layerscan.eval;

import io.layerscan.eval.GroundTruth.Row;
import io.layerscan.model.Disposition;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * scan 판정 목록을 정답표와 비교한다 (12/4 P5-b). <b>기술적 정답</b>만 본다 (10/16 결정). 확신도는 평가하지 않는다.
 *
 * <h2>행 나누기</h2>
 * <ul>
 *   <li>MVP 범위 밖: {@code rule_hint}가 {@link #MVP_RULES}에 없거나 {@code expected = OUT_OF_SCOPE}</li>
 *   <li>이번 실행에서 보지 않음: 평가 대상인데 그 파일이 이번 {@code --src}/{@code --deploy} 아래가 아님 ({@link EvalPaths#seen})</li>
 *   <li>나머지가 평가 대상</li>
 * </ul>
 *
 * <h2>매칭 (10/19 결정)</h2>
 * category가 같고 위치가 맞으면 맞음 (CWE는 보지 않음). 세 단계를 차례로 모든 경고에 적용한다 (앞 단계가 우선):
 * <ol>
 *   <li>파일·줄이 같음</li>
 *   <li>Java·Mapper XML이고 같은 메서드·SQL 요소 안 ({@link Boundaries}). 후보가 여럿이면 가장 가까운 줄, 같으면 위쪽 줄.
 *       그 파일에 경계 정보가 없으면 이 단계는 건너뛰고 {@link Result#boundaryMissing()}에 경로를 남긴다</li>
 *   <li>정답 행에 줄이 없으면(-) 경로(또는 URL)만 같으면 맞음</li>
 * </ol>
 * 경고 하나는 행 하나에만, 행 하나도 경고 하나에만 붙는다. 각 단계에서 평가 대상 행을 먼저 찾고, 없으면 범위 밖·보지 않음 행을 찾는다
 * (범위 밖 행에 붙은 경고는 점수에 들어가지 않지만 "정답표에 없는 경고"도 아니다).
 */
public final class Evaluator {

    /** MVP 규칙. README "Rules in this MVP"와 같아야 한다 (ProjectFilesTest가 확인). */
    public static final List<String> MVP_RULES = List.of("CODE-001", "CODE-002", "DEP-001");
    public static final String OUT_OF_SCOPE = "OUT_OF_SCOPE";

    /** 평가 대상 행 하나의 결과. */
    public enum Outcome {
        MATCH("일치"), MISS("미탐"), FALSE_POSITIVE("오탐"), MISMATCH("불일치"), NO_ALERT_SAFE("경고 없음");

        private final String label;

        Outcome(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        /** 잘못으로 세는 결과 (종료 코드 1). */
        public boolean isError() {
            return this == MISS || this == FALSE_POSITIVE || this == MISMATCH;
        }
    }

    /**
     * @param judgment  맞는 경고의 판정. 없으면 null
     * @param alertPath 맞는 경고의 정답표 기준 위치 (줄 포함). 없으면 null
     */
    public record RowResult(Row row, Outcome outcome, Judgment judgment, String alertPath) {
    }

    /** 정답표에 없는 경고와 그 정답표 기준 위치. */
    public record Unmatched(Judgment judgment, String path) {
    }

    /**
     * @param boundaryMissing 경계 정보가 없어 2번(같은 메서드·요소) 규칙을 쓰지 못한 경로
     */
    public record Result(int totalRows, List<RowResult> targets, List<Row> notSeen, List<Row> outOfScope,
                         List<Unmatched> unmatched, List<String> boundaryMissing) {

        public Result {
            targets = List.copyOf(targets);
            notSeen = List.copyOf(notSeen);
            outOfScope = List.copyOf(outOfScope);
            unmatched = List.copyOf(unmatched);
            boundaryMissing = List.copyOf(boundaryMissing);
        }

        public long count(Outcome outcome) {
            return targets.stream().filter(r -> r.outcome() == outcome).count();
        }

        /** 판정 일치의 분모: 맞는 경고가 있는 평가 대상 행 수. */
        public long withAlert() {
            return targets.stream().filter(r -> r.judgment() != null).count();
        }

        /** 미탐·오탐·불일치·정답표에 없는 경고가 하나도 없으면 true. */
        public boolean clean() {
            return unmatched.isEmpty() && targets.stream().noneMatch(r -> r.outcome().isError());
        }
    }

    private Evaluator() {
    }

    public static Result evaluate(GroundTruth truth, List<Judgment> judgments, EvalPaths paths, Boundaries boundaries)
            throws GroundTruth.FormatException {
        List<Row> targets = new ArrayList<>();
        List<Row> notSeen = new ArrayList<>();
        List<Row> outOfScope = new ArrayList<>();
        for (Row row : truth.rows()) {
            if (OUT_OF_SCOPE.equals(row.expected()) || !MVP_RULES.contains(row.ruleHint())) {
                outOfScope.add(row);
                continue;
            }
            validate(row);
            (paths.seen(row) ? targets : notSeen).add(row);
        }

        // 매칭 후보: 평가 대상 먼저, 그다음 범위 밖·보지 않음 행
        List<Row> others = new ArrayList<>(outOfScope);
        others.addAll(notSeen);
        Map<Row, Judgment> claimed = new IdentityHashMap<>();
        Map<Judgment, Row> matchedRow = new IdentityHashMap<>();
        List<String> alertPaths = judgments.stream().map(j -> paths.of(j.alert().location())).toList();
        Set<String> boundaryMissing = new LinkedHashSet<>();

        for (int pass = 1; pass <= 3; pass++) {
            for (int i = 0; i < judgments.size(); i++) {
                Judgment judgment = judgments.get(i);
                if (matchedRow.containsKey(judgment)) {
                    continue;
                }
                String path = alertPaths.get(i);
                int line = lineOf(judgment);
                Optional<Row> row = find(pass, judgment, path, line, targets, claimed, boundaries, boundaryMissing);
                if (row.isEmpty()) {
                    row = find(pass, judgment, path, line, others, claimed, boundaries, boundaryMissing);
                }
                if (row.isPresent()) {
                    claimed.put(row.get(), judgment);
                    matchedRow.put(judgment, row.get());
                }
            }
        }

        List<RowResult> results = new ArrayList<>();
        for (Row row : targets) {
            Judgment judgment = claimed.get(row);
            results.add(new RowResult(row, outcome(row, judgment), judgment,
                    judgment == null ? null : display(judgment, paths)));
        }
        List<Unmatched> unmatched = new ArrayList<>();
        for (int i = 0; i < judgments.size(); i++) {
            if (!matchedRow.containsKey(judgments.get(i))) {
                unmatched.add(new Unmatched(judgments.get(i), display(judgments.get(i), paths)));
            }
        }
        return new Result(truth.rows().size(), results, notSeen, outOfScope, unmatched,
                new ArrayList<>(boundaryMissing));
    }

    /** 평가 대상 행은 variant가 vuln·safe이고 expected가 처분 이름이어야 한다. */
    private static void validate(Row row) throws GroundTruth.FormatException {
        if (!row.variant().equals("vuln") && !row.variant().equals("safe")) {
            throw new GroundTruth.FormatException("정답표 " + row.csvLine() + "번째 줄: 평가 대상 행의 variant는 vuln 또는 safe여야 한다: "
                    + row.variant());
        }
        if (Arrays.stream(Disposition.values()).noneMatch(d -> d.name().equals(row.expected()))) {
            throw new GroundTruth.FormatException("정답표 " + row.csvLine() + "번째 줄: expected가 처분 이름이 아니다: "
                    + row.expected());
        }
    }

    private static Optional<Row> find(int pass, Judgment judgment, String path, int line, List<Row> rows,
                                      Map<Row, Judgment> claimed, Boundaries boundaries, Set<String> boundaryMissing) {
        String category = judgment.alert().category().name();
        List<Row> candidates = rows.stream()
                .filter(r -> !claimed.containsKey(r) && r.category().equals(category) && r.file().equals(path))
                .toList();
        return switch (pass) {
            case 1 -> candidates.stream().filter(r -> r.line() > 0 && r.line() == line).findFirst();
            case 2 -> sameBoundary(path, line, candidates, boundaries, boundaryMissing);
            default -> candidates.stream().filter(r -> r.line() == 0).findFirst();
        };
    }

    private static Optional<Row> sameBoundary(String path, int line, List<Row> candidates, Boundaries boundaries,
                                              Set<String> boundaryMissing) {
        List<Row> numbered = candidates.stream().filter(r -> r.line() > 0 && r.line() != line).toList();
        if (line <= 0 || numbered.isEmpty() || !Boundaries.applies(path)) {
            return Optional.empty();
        }
        if (!boundaries.known(path)) {
            boundaryMissing.add(path);
            return Optional.empty();
        }
        Optional<Boundaries.Range> range = boundaries.at(path, line);
        if (range.isEmpty()) {
            return Optional.empty();
        }
        return numbered.stream()
                .filter(r -> boundaries.at(path, r.line()).equals(range))
                .min((a, b) -> {
                    int byDistance = Integer.compare(Math.abs(a.line() - line), Math.abs(b.line() - line));
                    return byDistance != 0 ? byDistance : Integer.compare(a.line(), b.line());
                });
    }

    private static Outcome outcome(Row row, Judgment judgment) {
        boolean safe = row.variant().equals("safe");
        if (judgment == null) {
            return safe ? Outcome.NO_ALERT_SAFE : Outcome.MISS;
        }
        if (judgment.disposition().name().equals(row.expected())) {
            return Outcome.MATCH;
        }
        return safe && judgment.disposition() == Disposition.CONFIRMED ? Outcome.FALSE_POSITIVE : Outcome.MISMATCH;
    }

    private static int lineOf(Judgment judgment) {
        return judgment.alert().location() instanceof FileLocation file ? file.line() : 0;
    }

    private static String display(Judgment judgment, EvalPaths paths) {
        int line = lineOf(judgment);
        String path = paths.of(judgment.alert().location());
        return line > 0 ? path + ":" + line : path;
    }
}
