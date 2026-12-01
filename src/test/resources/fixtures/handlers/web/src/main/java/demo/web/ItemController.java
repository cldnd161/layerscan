package demo.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
@RequestMapping("/item")
public class ItemController {

    private static final String BASE = "/dyn";

    private final ItemService itemService = new ItemService();

    @GetMapping(value = "/preview", produces = "text/html;charset=UTF-8")
    @ResponseBody
    public String preview(@RequestParam("q") String q) {
        return "<b>" + q + "</b>";
    }

    @PostMapping(path = "/trim")
    @ResponseBody
    public String trim(@RequestParam("q") String q) {
        return q.trim();
    }

    @GetMapping(BASE + "/x")
    @ResponseBody
    public String dynamic(@RequestParam("q") String q) {
        return q;
    }

    @GetMapping("/view")
    public String view(@RequestParam("q") String q) {
        return "item/view";
    }

    @GetMapping("/vo")
    @ResponseBody
    public ItemVO vo(@RequestParam("q") String q) {
        return itemService.find(q);
    }

    @GetMapping("/constant")
    @ResponseBody
    public String constant(@RequestParam("q") String q) {
        return "OK";
    }

    @GetMapping("/count")
    @ResponseBody
    public String count(@RequestParam("q") String q) {
        return itemService.count();
    }
}
