package io.layerscan.model;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LocationTest {

    @Test
    void 파일_위치는_경로와_줄번호를_함께_보여준다() {
        Location location = new FileLocation("samples/vuln-groupware/BoardMapper.xml", 12);

        assertThat(location.display()).isEqualTo("samples/vuln-groupware/BoardMapper.xml:12");
    }

    @Test
    void 줄_정보가_없으면_콜론_0을_붙이지_않는다() {
        Location location = FileLocation.of("deploy/static/backup.zip");

        assertThat(location.display()).isEqualTo("deploy/static/backup.zip");
    }

    @Test
    void 윈도우_경로_구분자는_슬래시로_맞춘다() {
        Location location = new FileLocation("deploy\\static\\backup.zip", 0);

        assertThat(location.display()).isEqualTo("deploy/static/backup.zip");
    }

    @Test
    void URL_위치는_URL을_그대로_보여준다() {
        Location location = new UrlLocation("http://localhost:8080/login");

        assertThat(location.display()).isEqualTo("http://localhost:8080/login");
    }

    @Test
    void 빈_경로나_음수_줄번호는_거부한다() {
        assertThatThrownBy(() -> new FileLocation(" ", 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new FileLocation("a.xml", -1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new UrlLocation("")).isInstanceOf(IllegalArgumentException.class);
    }
}
