package io.layerscan.cli;

import io.layerscan.index.DefaultProjectIndexer;
import io.layerscan.index.ProjectIndex;
import io.layerscan.model.Axis;
import io.layerscan.model.Confidence;
import io.layerscan.model.ContextScope;
import io.layerscan.model.Disposition;
import io.layerscan.model.Effect;
import io.layerscan.model.Evidence;
import io.layerscan.model.FileLocation;
import io.layerscan.model.Judgment;
import io.layerscan.model.Strength;
import io.layerscan.model.TraceStep;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * P2-1 완료 기준: 샘플 앱 세트 1의 ${} 두 곳이 정답표대로 판정된다 (집 PC에서 확인).
 *
 * <p>module-a-mvc를 빌드한 적이 있으면 build/resources/main/mapper/에 Mapper XML 복사본이 있어 경고가 더 나온다.
 * 그 경고들은 ⑤ 코드 소유로 NOT_OWN_CODE여야 한다.</p>
 */
class SampleScanIntegrationTest {

    private static final Path ROOT = Path.of("samples/vuln-groupware");
    private static final String BOARD = "module-a-mvc/src/main/java/io/layerscan/sample/groupware/board/";
    private static final String MAPPER_XML = "module-a-mvc/src/main/resources/mapper/BoardMapper.xml";

    private static Evidence input(Judgment judgment) {
        return judgment.evidences().stream().filter(e -> e.axis() == Axis.INPUT_SOURCE).findFirst().orElseThrow();
    }

    private static Judgment at(List<Judgment> judgments, int line) {
        return judgments.stream()
                .filter(j -> j.alert().location().equals(new FileLocation(MAPPER_XML, line)))
                .findFirst().orElseThrow();
    }

    @Test
    void 세트1의_두_달러_치환이_정답표대로_판정된다() throws IOException {
        ProjectIndex index = new DefaultProjectIndexer().index(ROOT);
        List<Judgment> judgments = ScanRunner.standard(root -> index).judge(index);

        List<Judgment> own = judgments.stream().filter(j -> j.disposition() != Disposition.NOT_OWN_CODE).toList();
        assertThat(own).hasSize(2);
        assertThat(judgments).filteredOn(j -> j.disposition() == Disposition.NOT_OWN_CODE)
                .allMatch(j -> j.alert().location().display().contains("/build/"));

        Judgment days = at(own, 15);
        assertThat(days.disposition()).isEqualTo(Disposition.CONFIRMED);
        assertThat(days.confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(days.alert().module()).isEqualTo("module-a-mvc");
        Evidence daysInput = input(days);
        assertThat(daysInput.effect()).isEqualTo(Effect.RAISES);
        assertThat(daysInput.strength()).isEqualTo(Strength.STRONG);
        assertThat(daysInput.scope()).isEqualTo(ContextScope.CALLERS);
        assertThat(daysInput.location()).isEqualTo(new FileLocation(BOARD + "BoardController.java", 28));
        List<FileLocation> trace = daysInput.trace().stream().map(t -> (FileLocation) t.location()).toList();
        assertThat(trace).hasSize(4);
        assertThat(trace.get(0)).isEqualTo(new FileLocation(MAPPER_XML, 15));
        assertThat(trace.get(1).path()).isEqualTo(BOARD + "BoardMapper.java");
        assertThat(trace.get(2)).isEqualTo(new FileLocation(BOARD + "BoardService.java", 32));
        assertThat(trace.get(3)).isEqualTo(new FileLocation(BOARD + "BoardController.java", 30));

        Judgment sort = at(own, 8);
        assertThat(sort.disposition()).isEqualTo(Disposition.LIKELY_FALSE_POSITIVE);
        assertThat(sort.confidence()).isEqualTo(Confidence.HIGH);
        assertThat(sort.alert().module()).isEqualTo("module-a-mvc");
        Evidence sortInput = input(sort);
        assertThat(sortInput.effect()).isEqualTo(Effect.LOWERS);
        assertThat(sortInput.strength()).isEqualTo(Strength.STRONG);
        assertThat(sortInput.scope()).isEqualTo(ContextScope.FILE);
        assertThat(sortInput.location()).isEqualTo(new FileLocation(BOARD + "BoardService.java", 24));
        TraceStep lastStep = sortInput.trace().get(sortInput.trace().size() - 1);
        assertThat(lastStep.note()).contains("[1단계] BoardService.getBoardList");
        assertThat(lastStep.location()).isEqualTo(new FileLocation(BOARD + "BoardService.java", 25));
    }

    @Test
    void scan_명령은_CONFIRMED가_있어_종료코드_1() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        int code = ScanRunner.standard(new DefaultProjectIndexer()).scan(
                new ScanInputs(ROOT, null, null, null, null),
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(new ByteArrayOutputStream()));

        assertThat(code).isEqualTo(ScanRunner.EXIT_CONFIRMED);
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("[CONFIRMED / MEDIUM] SQLI CWE-89  " + MAPPER_XML + ":15");
    }
}
