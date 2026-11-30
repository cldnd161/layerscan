<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<%-- 관리자용 메모: ${param.memo} --%>
<!-- 예전 제목: ${param.oldTitle} -->
<html>
<head>
<title>${param.title}</title>
<script src="/static/js/app.js"></script>
<script>
    var keyword = '${param.keyword}';
    var page = ${param.page};
    // 사용자 '설명' 주석 안의 따옴표
    var mode = "${param.mode}";
</script>
</head>
<body>
<div class="${param.cssClass}">${param.body}</div>
<a href="/shop/item?no=${param.no}" onclick="go('${param.target}')">이동</a>
<c:out value="${param.safe}"/> <c:if test="${not empty param.flag}">플래그</c:if>
<input value="<c:out value='${param.keyword}'/>">
<p>${fn:escapeXml(param.escaped)}</p>
<p><%= request.getParameter("raw") %></p>
<script>var inline = '${param.inline}';</script><span>${param.after}</span>
<p>\${param.literal}</p>
<c:forEach var="item" items="${items}"><li>${item.name}</li></c:forEach>
</body>
</html>
