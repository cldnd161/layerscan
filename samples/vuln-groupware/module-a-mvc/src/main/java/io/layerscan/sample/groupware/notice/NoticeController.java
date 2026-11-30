package io.layerscan.sample.groupware.notice;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
@RequestMapping("/notice")
public class NoticeController {

    @Autowired
    private NoticeService noticeService;

    /**
     * 공지 상세 화면.
     */
    @RequestMapping(value = "/view", method = RequestMethod.GET)
    public String view(@RequestParam("noticeId") long noticeId, Model model) {
        model.addAttribute("notice", noticeService.getNotice(noticeId));
        return "notice/view";
    }

    /**
     * 공지 상세 화면 (신규 화면).
     */
    @RequestMapping(value = "/detail", method = RequestMethod.GET)
    public String detail() {
        return "notice/detail";
    }

    @RequestMapping(value = "/api/view", method = RequestMethod.GET)
    @ResponseBody
    public NoticeVO apiView(@RequestParam("noticeId") long noticeId) {
        return noticeService.getNotice(noticeId);
    }

    /**
     * 공지 인쇄 화면.
     */
    @RequestMapping(value = "/print", method = RequestMethod.GET)
    public String print(@RequestParam("noticeId") long noticeId, Model model) {
        model.addAttribute("notice", noticeService.getNotice(noticeId));
        return "notice/print";
    }
}
