package io.layerscan.sample.groupware.user;

/**
 * 사내 주소록 응답 항목.
 */
public class UserDirectoryDto {

    private final String name;
    private final String dept;

    public UserDirectoryDto(String name, String dept) {
        this.name = name;
        this.dept = dept;
    }

    public String getName() {
        return name;
    }

    public String getDept() {
        return dept;
    }
}
