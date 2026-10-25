<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>게시판</title>
</head>
<body>
<h2>게시판</h2>

<form method="get" action="<c:url value='/board/search'/>">
    <select name="days">
        <option value="7">1주</option>
        <option value="30" selected>1개월</option>
        <option value="365">1년</option>
    </select>
    <input type="text" name="keyword" value="<c:out value='${param.keyword}'/>">
    <button type="submit">검색</button>
</form>

<p>
    정렬:
    <a href="<c:url value='/board/list'><c:param name='sort' value='TITLE'/></c:url>">제목순</a>
    <a href="<c:url value='/board/list'><c:param name='sort' value='REG_DATE'/></c:url>">최신순</a>
</p>

<table border="1">
    <thead>
    <tr>
        <th>번호</th>
        <th>제목</th>
        <th>작성자</th>
        <th>등록일</th>
    </tr>
    </thead>
    <tbody>
    <c:forEach var="board" items="${boardList}">
        <tr>
            <td><c:out value="${board.boardNo}"/></td>
            <td><c:out value="${board.title}"/></td>
            <td><c:out value="${board.writerName}"/></td>
            <td><c:out value="${board.regDate}"/></td>
        </tr>
    </c:forEach>
    </tbody>
</table>
</body>
</html>
