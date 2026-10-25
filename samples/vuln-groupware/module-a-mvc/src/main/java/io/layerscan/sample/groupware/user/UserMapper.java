package io.layerscan.sample.groupware.user;

import java.util.List;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface UserMapper {

    UserVO selectUser(@Param("userId") String userId);

    List<UserVO> selectUserList();

    int insertPasswordReset(@Param("userId") String userId, @Param("token") String token);
}
