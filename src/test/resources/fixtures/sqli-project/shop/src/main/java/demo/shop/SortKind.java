package demo.shop;

public enum SortKind {

    NAME("NAME"),
    PRICE("PRICE");

    private final String column;

    SortKind(String column) {
        this.column = column;
    }

    public String column() {
        return column;
    }
}
