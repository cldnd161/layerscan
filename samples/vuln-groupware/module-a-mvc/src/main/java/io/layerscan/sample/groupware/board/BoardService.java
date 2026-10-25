package io.layerscan.sample.groupware.board;

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class BoardService {

    @Autowired
    private BoardMapper boardMapper;

    /**
     * 게시판 목록을 정렬 기준에 따라 조회한다.
     */
    public List<BoardVO> getBoardList(String sort) {
        SortType sortType;
        try {
            sortType = SortType.valueOf(sort);
        } catch (IllegalArgumentException e) {
            sortType = SortType.REG_DATE;
        }
        String sortColumn = sortType.column();
        return boardMapper.selectBoardList(sortColumn);
    }

    /**
     * 최근 기간(일) 안의 게시글을 제목으로 검색한다.
     */
    public List<BoardVO> searchBoard(String keyword, String days) {
        return boardMapper.searchByTitle(keyword, days);
    }
}
