package io.layerscan.sample.groupware.notice;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface NoticeMapper {

    NoticeVO selectNotice(@Param("noticeNo") long noticeNo);
}
