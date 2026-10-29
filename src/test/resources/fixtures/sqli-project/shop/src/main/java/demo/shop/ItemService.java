package demo.shop;

public class ItemService {

    private static final String TABLE = "ITEM";

    private ItemMapper itemMapper;

    public void search(String keyword) {
        itemMapper.findByKeyword(keyword);
    }

    public void sorted(String sort) {
        SortKind kind = SortKind.valueOf(sort);
        String sortColumn = kind.column();
        itemMapper.listSorted(sortColumn);
    }

    public void fixed() {
        itemMapper.listFrom(TABLE);
    }

    public void recent(String days) {
        itemMapper.findRecent("1 " + days);
    }

    public void sharedFromRequest(String col) {
        itemMapper.shared(col);
    }

    public void sharedFromEnum(SortKind kind) {
        String col = kind.column();
        itemMapper.shared(col);
    }

    public void bothA(SortKind kind) {
        itemMapper.bothEnum(kind.column());
    }

    public void bothB() {
        SortKind kind = SortKind.NAME;
        itemMapper.bothEnum(kind.column());
    }
}
