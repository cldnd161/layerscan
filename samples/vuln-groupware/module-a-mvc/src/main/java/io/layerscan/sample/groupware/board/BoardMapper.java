package io.layerscan.sample.groupware.board;

import java.util.List;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface BoardMapper {

    List<BoardVO> selectBoardList(@Param("sortColumn") String sortColumn);

    List<BoardVO> searchByTitle(@Param("keyword") String keyword, @Param("days") String days);
}
