<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>사용자 정보</title>
</head>
<body>
<h2>사용자 정보</h2>

<table border="1">
    <tr>
        <th>아이디</th>
        <td><c:out value="${user.userId}"/></td>
    </tr>
    <tr>
        <th>이름</th>
        <td><c:out value="${user.userName}"/></td>
    </tr>
    <tr>
        <th>부서</th>
        <td><c:out value="${user.deptName}"/></td>
    </tr>
    <tr>
        <th>이메일</th>
        <td><c:out value="${user.email}"/></td>
    </tr>
    <tr>
        <th>휴대폰</th>
        <td><c:out value="${user.mobile}"/></td>
    </tr>
</table>
</body>
</html>
