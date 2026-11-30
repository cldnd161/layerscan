<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>공지사항 인쇄</title>
</head>
<body onload="window.print()">
<h2><c:out value="${param.title}" escapeXml="false"/></h2>
<div class="notice-meta">
    <c:out value="${notice.writerName}"/> | <c:out value="${notice.regDate}"/>
</div>
<div class="notice-content"><c:out value="${notice.content}"/></div>
</body>
</html>
