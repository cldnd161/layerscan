package io.layerscan.sample.groupware.user;

import javax.servlet.http.HttpSession;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;

import io.layerscan.sample.groupware.common.LoginUser;

@Controller
@RequestMapping("/user")
public class UserController {

    @Autowired
    private UserService userService;

    @RequestMapping(value = "/info", method = RequestMethod.GET)
    public String info(@RequestParam("userId") String userId, Model model) {
        UserVO user = userService.getUser(userId);
        model.addAttribute("user", user);
        return "user/info";
    }

    @RequestMapping(value = "/me", method = RequestMethod.GET)
    public String me(HttpSession session, Model model) {
        LoginUser loginUser = (LoginUser) session.getAttribute(LoginUser.SESSION_KEY);
        if (loginUser == null) {
            return "redirect:/login";
        }
        UserVO user = userService.getUser(loginUser.getUserId());
        model.addAttribute("user", user);
        return "user/info";
    }
}
