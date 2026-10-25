package io.layerscan.model;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EvidenceTest {

    private static final Location LOCATION = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);

    @Test
    void 위치와_범위를_가진_근거를_만든다() {
        Evidence evidence = new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 ${keyword}에 도달", LOCATION, ContextScope.CALLERS, List.of());

        assertThat(evidence.location()).isEqualTo(LOCATION);
        assertThat(evidence.scope()).isEqualTo(ContextScope.CALLERS);
        assertThat(evidence.trace()).isEmpty();
    }

    @Test
    void 위치가_없으면_거부한다() {
        assertThatThrownBy(() -> new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 ${keyword}에 도달", null, ContextScope.LINE, List.of()))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("location");
    }

    @Test
    void 범위가_없으면_거부한다() {
        assertThatThrownBy(() -> new Evidence(Axis.INPUT_SOURCE, Effect.RAISES, Strength.STRONG,
                "요청 파라미터 keyword가 ${keyword}에 도달", LOCATION, null, List.of()))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("scope");
    }
}
