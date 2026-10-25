package io.layerscan.sample.groupware.notice;

/**
 * 공지사항.
 */
public class NoticeVO {

    private long noticeNo;
    private String title;
    private String content;
    private String writerName;
    private String regDate;

    public long getNoticeNo() {
        return noticeNo;
    }

    public void setNoticeNo(long noticeNo) {
        this.noticeNo = noticeNo;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getContent() {
        return content;
    }

    public void setContent(String content) {
        this.content = content;
    }

    public String getWriterName() {
        return writerName;
    }

    public void setWriterName(String writerName) {
        this.writerName = writerName;
    }

    public String getRegDate() {
        return regDate;
    }

    public void setRegDate(String regDate) {
        this.regDate = regDate;
    }
}
