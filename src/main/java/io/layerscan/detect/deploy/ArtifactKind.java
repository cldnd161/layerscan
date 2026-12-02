package io.layerscan.detect.deploy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * 위험 파일 분류 (DEP-001). 탐지기와 ⑤ 수집기가 같이 쓴다.
 *
 * <p>10/14 결정: 고위험 확장자 / 압축 파일 두 묶음. 압축 파일은 파일명에 백업·덤프 성격의 패턴이 있을 때만 강한 근거다.</p>
 *
 * @param extension 맞은 확장자 (예: ".tar.gz"). 끝이 '~'면 "~"
 * @param highRisk  고위험 묶음이면 true, 압축 묶음이면 false
 */
public record ArtifactKind(String extension, boolean highRisk) {

    static final List<String> HIGH_RISK = List.of(".sql", ".dump", ".bak", ".old", ".orig", ".swp", ".env", ".log");
    static final List<String> ARCHIVES = List.of(".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".7z", ".rar", ".war");

    /** 긴 것부터 검사해 ".tar.gz"가 ".gz"로 잡히지 않게 한다. */
    private static final List<String> BY_LENGTH = Stream.concat(HIGH_RISK.stream(), ARCHIVES.stream())
            .sorted(Comparator.comparingInt(String::length).reversed()).toList();

    /** 단어 시작에서만 본다: "feedback"·"mydb"는 아님, "backup_"·"db-"·"site_bak"은 맞음. */
    private static final Pattern NAME_WORD = Pattern.compile("(?<![a-z])(backup|bak|dump|db)");
    private static final Pattern DATE = Pattern.compile("(?<!\\d)(\\d{8}|\\d{4}[-_]\\d{2})(?!\\d)");

    public static Optional<ArtifactKind> classify(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (lower.endsWith("~")) {
            return Optional.of(new ArtifactKind("~", true));
        }
        for (String extension : BY_LENGTH) {
            if (lower.endsWith(extension)) {
                return Optional.of(new ArtifactKind(extension, HIGH_RISK.contains(extension)));
            }
        }
        return Optional.empty();
    }

    /** 사람이 읽을 분류. 예: "압축 파일(.zip)", "고위험 파일(.sql)", "편집기 백업 파일(끝이 ~)" */
    public String label() {
        if (extension.equals("~")) {
            return "편집기 백업 파일(끝이 ~)";
        }
        return (highRisk ? "고위험 파일(" : "압축 파일(") + extension + ")";
    }

    /**
     * 확장자를 뗀 파일명에서 백업·덤프 성격의 패턴. 예: ["backup", "날짜 패턴 20240115"].
     */
    public List<String> nameHints(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        String base = extension.equals("~")
                ? lower.substring(0, lower.length() - 1)
                : lower.substring(0, lower.length() - extension.length());
        List<String> hints = new ArrayList<>();
        Matcher word = NAME_WORD.matcher(base);
        while (word.find()) {
            if (!hints.contains(word.group(1))) {
                hints.add(word.group(1));
            }
        }
        Matcher date = DATE.matcher(base);
        if (date.find()) {
            hints.add("날짜 패턴 " + date.group(1));
        }
        return hints;
    }
}
