package io.layerscan.sample.groupware.board;

/**
 * 게시판 목록 정렬 기준.
 */
public enum SortType {

    TITLE("TITLE"),
    REG_DATE("REG_DATE");

    private final String column;

    SortType(String column) {
        this.column = column;
    }

    public String column() {
        return column;
    }
}
