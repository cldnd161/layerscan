<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>로그인</title>
</head>
<body>
<h2>로그인</h2>

<c:if test="${not empty message}">
    <p class="message"><c:out value="${message}"/></p>
</c:if>

<form method="post" action="<c:url value='/login'/>">
    <p><label>아이디 <input type="text" name="userId"></label></p>
    <p><label>비밀번호 <input type="password" name="password"></label></p>
    <button type="submit">로그인</button>
</form>

<p><a href="<c:url value='/password/reset-request'/>">비밀번호를 잊으셨나요?</a></p>
</body>
</html>
