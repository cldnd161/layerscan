<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<c:url var="apiUrl" value="/notice/api/view"/>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>공지사항</title>
</head>
<body>
<h2>공지사항</h2>

<div id="notice"
     data-api-url="<c:out value='${apiUrl}'/>"
     data-notice-id="<c:out value='${param.noticeId}'/>">
    <div class="notice-title" id="noticeTitle"></div>
    <div class="notice-meta" id="noticeMeta"></div>
    <div class="notice-content" id="noticeContent"></div>
</div>

<script>
    (function () {
        var box = document.getElementById('notice');
        var url = box.getAttribute('data-api-url')
            + '?noticeId=' + encodeURIComponent(box.getAttribute('data-notice-id'));

        var xhr = new XMLHttpRequest();
        xhr.open('GET', url);
        xhr.onload = function () {
            if (xhr.status !== 200) {
                return;
            }
            var notice = JSON.parse(xhr.responseText);
            document.getElementById('noticeTitle').textContent = notice.title;
            document.getElementById('noticeMeta').textContent = notice.writerName + ' | ' + notice.regDate;
            document.getElementById('noticeContent').textContent = notice.content;
            document.title = notice.title + ' - 공지사항';
        };
        xhr.send();
    })();
</script>
</body>
</html>
