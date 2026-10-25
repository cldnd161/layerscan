package io.layerscan.sample.groupware.notice;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class NoticeService {

    @Autowired
    private NoticeMapper noticeMapper;

    public NoticeVO getNotice(long noticeNo) {
        return noticeMapper.selectNotice(noticeNo);
    }
}
