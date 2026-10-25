<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>공지사항</title>
<script>
    var noticeTitle = '${param.title}';
    document.title = noticeTitle + ' - 공지사항';
</script>
</head>
<body>
<h2>공지사항</h2>

<div class="notice-title">${param.title}</div>
<div class="notice-meta">
    <c:out value="${notice.writerName}"/> | <c:out value="${notice.regDate}"/>
</div>
<div class="notice-content"><c:out value="${notice.content}"/></div>

<p><a href="<c:url value='/board/list'/>">게시판으로</a></p>
</body>
</html>
