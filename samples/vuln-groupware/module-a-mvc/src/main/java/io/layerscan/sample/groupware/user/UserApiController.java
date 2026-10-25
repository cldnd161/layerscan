package io.layerscan.sample.groupware.user;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/user/api")
public class UserApiController {

    @Autowired
    private UserService userService;

    @RequestMapping(value = "/list", method = RequestMethod.GET)
    public List<UserVO> list() {
        return userService.getUserList();
    }

    @RequestMapping(value = "/directory", method = RequestMethod.GET)
    public List<UserDirectoryDto> directory() {
        return userService.getUserDirectory();
    }
}
