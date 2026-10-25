package io.layerscan.sample.groupware.login;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;

import io.layerscan.sample.groupware.common.LoginUser;
import io.layerscan.sample.groupware.common.PasswordHasher;
import io.layerscan.sample.groupware.user.UserService;
import io.layerscan.sample.groupware.user.UserVO;

@Controller
public class LoginController {

    @Autowired
    private UserService userService;

    @RequestMapping(value = "/login", method = RequestMethod.GET)
    public String loginForm() {
        return "login/login";
    }

    @RequestMapping(value = "/login", method = RequestMethod.POST)
    public String login(@RequestParam("userId") String userId, @RequestParam("password") String password,
                        HttpServletRequest request, Model model) {
        UserVO user = userService.getUser(userId);
        if (user == null) {
            model.addAttribute("message", "존재하지 않는 아이디입니다.");
            return "login/login";
        }
        if (!PasswordHasher.matches(password, user.getPasswordHash())) {
            model.addAttribute("message", "비밀번호가 일치하지 않습니다.");
            return "login/login";
        }

        HttpSession oldSession = request.getSession(false);
        if (oldSession != null) {
            oldSession.invalidate();
        }
        HttpSession session = request.getSession(true);
        session.setAttribute(LoginUser.SESSION_KEY, new LoginUser(user.getUserId(), user.getUserName()));
        return "redirect:/board/list";
    }

    @RequestMapping(value = "/password/reset-request", method = RequestMethod.GET)
    public String resetRequestForm() {
        return "login/reset-request";
    }

    @RequestMapping(value = "/password/reset-request", method = RequestMethod.POST)
    public String resetRequest(@RequestParam("userId") String userId, Model model) {
        userService.requestPasswordReset(userId);
        model.addAttribute("message", "입력하신 정보로 안내를 보냈습니다.");
        return "login/reset-request";
    }
}
