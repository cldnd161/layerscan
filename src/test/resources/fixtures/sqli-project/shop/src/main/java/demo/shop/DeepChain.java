package demo.shop;

public class DeepChain {

    private ItemMapper itemMapper;

    public void a(String v) {
        b(v);
    }

    public void b(String v) {
        c(v);
    }

    public void c(String v) {
        itemMapper.deep(v);
    }
}
