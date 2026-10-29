package demo.shop;

public class Printer {

    public void print(String text) {
    }

    public void print(String text, int copies) {
    }

    public void use() {
        print("a");
        this.print("b", 2);
        print();
    }
}
