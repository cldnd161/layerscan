<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>비밀번호 재설정</title>
</head>
<body>
<h2>비밀번호 재설정</h2>

<c:if test="${not empty message}">
    <p class="message"><c:out value="${message}"/></p>
</c:if>

<form method="post" action="<c:url value='/password/reset-request'/>">
    <p><label>아이디 <input type="text" name="userId"></label></p>
    <button type="submit">안내 받기</button>
</form>

<p><a href="<c:url value='/login'/>">로그인으로</a></p>
</body>
</html>
