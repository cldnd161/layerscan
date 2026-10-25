package io.layerscan.sample.groupware.user;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class UserService {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private UserMapper userMapper;

    public UserVO getUser(String userId) {
        return userMapper.selectUser(userId);
    }

    public List<UserVO> getUserList() {
        return userMapper.selectUserList();
    }

    public List<UserDirectoryDto> getUserDirectory() {
        List<UserDirectoryDto> directory = new ArrayList<UserDirectoryDto>();
        for (UserVO user : userMapper.selectUserList()) {
            directory.add(new UserDirectoryDto(user.getUserName(), user.getDeptName()));
        }
        return directory;
    }

    /**
     * 비밀번호 재설정 요청을 기록한다. 안내 메일은 별도 발송 작업이 TB_PASSWORD_RESET을 읽어 보낸다.
     */
    public void requestPasswordReset(String userId) {
        UserVO user = userMapper.selectUser(userId);
        if (user != null) {
            byte[] tokenBytes = new byte[32];
            RANDOM.nextBytes(tokenBytes);
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
            userMapper.insertPasswordReset(user.getUserId(), token);
        }
    }
}
