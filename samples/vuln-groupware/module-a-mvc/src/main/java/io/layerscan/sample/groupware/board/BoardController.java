package io.layerscan.sample.groupware.board;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
@RequestMapping("/board")
public class BoardController {

    @Autowired
    private BoardService boardService;

    @RequestMapping(value = "/list", method = RequestMethod.GET)
    public String list(@RequestParam(value = "sort", required = false, defaultValue = "REG_DATE") String sort,
                       Model model) {
        model.addAttribute("boardList", boardService.getBoardList(sort));
        return "board/list";
    }

    @RequestMapping(value = "/search", method = RequestMethod.GET)
    public String search(@RequestParam("keyword") String keyword,
                         @RequestParam(value = "days", required = false, defaultValue = "30") String days,
                         Model model) {
        model.addAttribute("boardList", boardService.searchBoard(keyword, days));
        return "board/list";
    }

    @GetMapping(value = "/preview", produces = "text/html;charset=UTF-8")
    @ResponseBody
    public String preview(@RequestParam("name") String name) {
        return "<div class=\"preview\">" + name + "</div>";
    }
}
