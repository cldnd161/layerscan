package io.layerscan.sample.groupware.common;

import java.io.Serializable;

/**
 * 세션에 저장되는 로그인 사용자 정보.
 */
public class LoginUser implements Serializable {

    private static final long serialVersionUID = 1L;

    public static final String SESSION_KEY = "loginUser";

    private String userId;
    private String userName;

    public LoginUser() {
    }

    public LoginUser(String userId, String userName) {
        this.userId = userId;
        this.userName = userName;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getUserName() {
        return userName;
    }

    public void setUserName(String userName) {
        this.userName = userName;
    }
}
