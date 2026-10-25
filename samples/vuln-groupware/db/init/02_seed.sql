-- groupware 더미 데이터 (실존 인물·회사와 관계없음)
-- 비밀번호 원문은 README에만 적는다. 여기에는 PasswordHasher로 만든 해시만 둔다.
SET NAMES utf8mb4;

INSERT INTO TB_USER (USER_ID, USER_NAME, DEPT_NAME, EMAIL, MOBILE, RESIDENT_NO, PASSWORD_HASH) VALUES
('user01', '사용자01', '개발팀', 'user01@example.com', '010-0000-0001', '000000-0000000', 'pbkdf2$100000$pa29DSb5a9Twt+4n6DA75w==$gm5QB4N3ND0inKsMgNP98/XBFTms3IkxmU+SNf5yttY='),
('user02', '사용자02', '개발팀', 'user02@example.com', '010-0000-0002', '000000-0000000', 'pbkdf2$100000$krJUmbgYP2nRFq7unPVNrA==$WPKmKiOAMxIrdJuoQcDnQmSrgIsVVvk7+1iPiBs0xg4='),
('user03', '사용자03', '기획팀', 'user03@example.com', '010-0000-0003', '000000-0000000', 'pbkdf2$100000$4U/XDMCoMN+3V5KcurY2Xg==$Ie9cKGEsbpueR1+Gp01PN3iyXUQ/hySDfvwKTRrCUPY='),
('user04', '사용자04', '인사팀', 'user04@example.com', '010-0000-0004', '000000-0000000', 'pbkdf2$100000$rkp74rlU5rPmw2O8rgnyZg==$H5AUaEdaIPO6N18rsh6+xHW2IN2pjn8j0mViya5D6bw='),
('user05', '사용자05', '총무팀', 'user05@example.com', '010-0000-0005', '000000-0000000', 'pbkdf2$100000$fU5Ezijr2hrGgvthYuQqnw==$FsGemFtDs3gYuhiMcdSJ/JqMELdPHbWj3L7W5KZKl7g=');

INSERT INTO TB_BOARD (TITLE, CONTENT, WRITER_NAME, REG_DATE) VALUES
('주간 회의 안내', '이번 주 회의는 목요일 오후에 진행합니다.', '사용자01', NOW() - INTERVAL 2 DAY),
('사내 도서 신청', '읽고 싶은 도서를 댓글로 남겨 주세요.', '사용자03', NOW() - INTERVAL 10 DAY),
('개발 환경 점검', '다음 주 개발 서버 점검이 있습니다.', '사용자02', NOW() - INTERVAL 40 DAY),
('연말 행사 준비', '행사 준비 인원을 모집합니다.', '사용자05', NOW() - INTERVAL 200 DAY);

INSERT INTO TB_NOTICE (TITLE, CONTENT, WRITER_NAME, REG_DATE) VALUES
('시스템 점검 공지', '토요일 새벽 시스템 점검이 예정되어 있습니다.', '사용자04', NOW() - INTERVAL 1 DAY),
('보안 교육 안내', '전 직원 대상 보안 교육이 진행됩니다.', '사용자04', NOW() - INTERVAL 7 DAY);
