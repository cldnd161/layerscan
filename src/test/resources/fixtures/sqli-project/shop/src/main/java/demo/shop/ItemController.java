package demo.shop;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class ItemController {

    private ItemService itemService;
    private DeepChain deepChain;

    @GetMapping("/items/search")
    public String search(@RequestParam("keyword") String keyword) {
        itemService.search(keyword);
        return "items";
    }

    @GetMapping("/items/recent")
    public String recent(@RequestParam("days") String days) {
        itemService.recent(days);
        return "items";
    }

    @GetMapping("/items/deep")
    public String deep(@RequestParam("v") String v) {
        deepChain.a(v);
        return "items";
    }

    @GetMapping("/items/shared")
    public String shared(@RequestParam("col") String col) {
        itemService.sharedFromRequest(col);
        return "items";
    }
}
