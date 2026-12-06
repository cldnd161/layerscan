package io.layerscan.eval;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * 정답표 CSV (12/4 P5-b). 헤더는 {@link #HEADER} 그대로여야 한다.
 *
 * <ul>
 *   <li>한 줄을 최대 10열로 나눈다. 마지막 열(note)은 나머지 전부라 쉼표가 들어가도 된다.</li>
 *   <li>큰따옴표로 감싼 필드를 읽는다 (안의 {@code ""}는 {@code "} 하나). 따옴표 안의 줄바꿈은 지원하지 않는다.</li>
 *   <li>빈 줄은 건너뛴다. 파일 앞의 BOM은 뗀다.</li>
 *   <li>{@code line}이 {@code -}면 줄 없음(0). 열이 모자라거나 줄 번호가 숫자가 아니면 {@link FormatException}.</li>
 * </ul>
 */
public record GroundTruth(List<Row> rows) {

    public static final String HEADER = "set_id,variant,file,line,rule_hint,category,cwe,expected,decisive_axis,note";
    private static final int COLUMNS = 10;

    public GroundTruth {
        rows = List.copyOf(rows);
    }

    /**
     * 정답표 한 행.
     *
     * @param csvLine 파일에서의 줄 번호 (1부터, 헤더가 1). 오류 메시지용
     * @param line    줄 번호. {@code -}면 0
     */
    public record Row(int csvLine, String setId, String variant, String file, int line, String ruleHint,
                      String category, String cwe, String expected, String decisiveAxis, String note) {

        /** 파일이 URL이면 true (예: RUN-002 행). */
        public boolean isUrl() {
            return file.startsWith("http://") || file.startsWith("https://");
        }

        /** 표시용 위치. 줄이 없으면 경로만. */
        public String display() {
            return line > 0 ? file + ":" + line : file;
        }
    }

    /** 정답표 형식 오류. 종료 코드 2로 이어진다. */
    public static final class FormatException extends Exception {
        private static final long serialVersionUID = 1L;

        public FormatException(String message) {
            super(message);
        }
    }

    public static GroundTruth read(Path file) throws IOException, FormatException {
        return parse(Files.readString(file, StandardCharsets.UTF_8));
    }

    public static GroundTruth parse(String text) throws FormatException {
        if (text.startsWith("﻿")) {
            text = text.substring(1);
        }
        List<String> lines = text.lines().toList();
        if (lines.isEmpty() || !lines.get(0).strip().equals(HEADER)) {
            throw new FormatException("정답표 첫 줄이 헤더가 아니다. 기대: " + HEADER);
        }
        List<Row> rows = new ArrayList<>();
        for (int i = 1; i < lines.size(); i++) {
            String raw = lines.get(i);
            if (raw.isBlank()) {
                continue;
            }
            int csvLine = i + 1;
            List<String> f = split(raw, csvLine);
            if (f.size() < COLUMNS) {
                throw new FormatException("정답표 " + csvLine + "번째 줄: 열이 " + f.size() + "개다 (10개 필요)");
            }
            rows.add(new Row(csvLine, f.get(0), f.get(1), f.get(2), lineOf(f.get(3), csvLine), f.get(4), f.get(5),
                    f.get(6), f.get(7), f.get(8), f.get(9)));
        }
        return new GroundTruth(rows);
    }

    /** 최대 10열로 나눈다. 10번째 열은 줄의 나머지 전부 (따옴표로 감쌌으면 벗긴다). */
    static List<String> split(String line, int csvLine) throws FormatException {
        List<String> fields = new ArrayList<>();
        int i = 0;
        while (fields.size() < COLUMNS - 1) {
            if (i > line.length()) {
                return fields;     // 열 부족: 호출한 쪽이 개수로 오류를 낸다
            }
            int[] end = new int[1];
            fields.add(field(line, i, end, csvLine));
            i = end[0];
            if (i < line.length() && line.charAt(i) == ',') {
                i++;
            } else {
                return fields;     // 줄 끝
            }
        }
        String rest = line.substring(i);
        if (rest.startsWith("\"")) {
            int[] end = new int[1];
            String value = field(line, i, end, csvLine);
            if (end[0] != line.length()) {
                throw new FormatException("정답표 " + csvLine + "번째 줄: note 열의 닫는 따옴표 뒤에 글자가 있다");
            }
            rest = value;
        }
        fields.add(rest);
        return fields;
    }

    /** start부터 필드 하나를 읽는다. end[0]에 필드 다음 위치(쉼표 또는 줄 끝)를 넣는다. */
    private static String field(String line, int start, int[] end, int csvLine) throws FormatException {
        if (start < line.length() && line.charAt(start) == '"') {
            StringBuilder sb = new StringBuilder();
            int i = start + 1;
            while (true) {
                if (i >= line.length()) {
                    throw new FormatException("정답표 " + csvLine + "번째 줄: 따옴표가 닫히지 않았다");
                }
                char c = line.charAt(i);
                if (c == '"') {
                    if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                        sb.append('"');
                        i += 2;
                        continue;
                    }
                    end[0] = i + 1;
                    if (end[0] < line.length() && line.charAt(end[0]) != ',') {
                        throw new FormatException("정답표 " + csvLine + "번째 줄: 닫는 따옴표 뒤에 쉼표가 없다");
                    }
                    return sb.toString();
                }
                sb.append(c);
                i++;
            }
        }
        int comma = line.indexOf(',', start);
        end[0] = comma < 0 ? line.length() : comma;
        return line.substring(start, end[0]);
    }

    private static int lineOf(String value, int csvLine) throws FormatException {
        if (value.equals("-")) {
            return 0;
        }
        try {
            int line = Integer.parseInt(value);
            if (line > 0) {
                return line;
            }
        } catch (NumberFormatException ignored) {
            // 아래에서 오류
        }
        throw new FormatException("정답표 " + csvLine + "번째 줄: line은 1 이상의 숫자 또는 - 이어야 한다: " + value);
    }
}
