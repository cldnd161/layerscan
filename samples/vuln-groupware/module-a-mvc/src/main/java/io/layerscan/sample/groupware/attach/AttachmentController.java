package io.layerscan.sample.groupware.attach;

import java.io.IOException;
import java.net.URLEncoder;

import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;

import io.layerscan.sample.groupware.common.LoginUser;

@Controller
@RequestMapping("/attach")
public class AttachmentController {

    @Autowired
    private AttachmentService attachmentService;

    @RequestMapping(value = "/download", method = RequestMethod.GET)
    public void download(@RequestParam("attachNo") long attachNo, HttpSession session,
                         HttpServletResponse response) throws IOException {
        if (session.getAttribute(LoginUser.SESSION_KEY) == null) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        AttachmentVO attach = attachmentService.getAttachment(attachNo);
        if (attach == null) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        String fileName = URLEncoder.encode(attach.getOriginalName(), "UTF-8").replace("+", "%20");
        response.setContentType("application/octet-stream");
        response.setHeader("Content-Disposition", "attachment; filename*=UTF-8''" + fileName);
        attachmentService.download(attach, response.getOutputStream());
    }

    @RequestMapping(value = "/refresh", method = RequestMethod.POST)
    public String refresh(@RequestParam("attachNo") long attachNo, HttpSession session,
                          HttpServletResponse response) throws IOException {
        if (session.getAttribute(LoginUser.SESSION_KEY) == null) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return null;
        }
        AttachmentVO attach = attachmentService.getAttachment(attachNo);
        if (attach == null) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return null;
        }
        attachmentService.refreshMetadata(attach);
        return "redirect:/board/list";
    }
}
