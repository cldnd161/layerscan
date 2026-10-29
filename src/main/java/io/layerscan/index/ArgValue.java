package io.layerscan.index;

import java.util.List;

/**
 * 호출 인자 하나를 색인할 때 미리 분류한 결과. 축 ① 입력 출처 수집기가 이 분류를 해석한다.
 * 모든 값은 원문({@link #text()})과 그 원문이 있는 줄({@link #line()})을 가진다.
 */
public sealed interface ArgValue {

    String text();

    int line();

    /** 문자열·숫자·불리언 등 리터럴. */
    record Literal(String text, int line) implements ArgValue {
    }

    /** 리터럴로 초기화한 static final 필드. */
    record Constant(String text, int line) implements ArgValue {
    }

    /** 호출한 메서드의 파라미터를 그대로 넘김. */
    record Param(int index, String name, String text, int line) implements ArgValue {
    }

    /**
     * 지역 변수. 선언 타입과, 초기값·대입값 각각의 분류를 가진다 (대입값 안의 지역 변수는 다시 펼치지 않는다).
     *
     * @param declaredType 해석한 선언 타입 (FQCN 또는 해석 못 한 이름, {@code var}면 "var")
     */
    record LocalVar(String name, String declaredType, List<ArgValue> assignments, String text, int line)
            implements ArgValue {
        public LocalVar {
            assignments = List.copyOf(assignments);
        }
    }

    /**
     * 변수(지역 변수·파라미터·필드)에 대한 메서드 호출. 예: {@code sortType.column()}
     *
     * @param receiverType 받는 변수의 선언 타입 (FQCN 또는 해석 못 한 이름)
     */
    record CallOnVar(String variable, String receiverType, String method, String text, int line)
            implements ArgValue {
    }

    /** {@code HttpServletRequest} 변수의 {@code getParameter("name")}. */
    record RequestParameter(String parameterName, String text, int line) implements ArgValue {
    }

    /** 그 밖의 모든 것 (문자열 연결, 다른 메서드 호출 결과, 필드 값 등). */
    record Other(String text, int line) implements ArgValue {
    }
}
