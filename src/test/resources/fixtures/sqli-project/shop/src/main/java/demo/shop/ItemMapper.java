package demo.shop;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ItemMapper {

    void findByKeyword(@Param("keyword") String keyword);

    void listSorted(@Param("sortColumn") String sortColumn);

    void listFrom(@Param("table") String table);

    void findRecent(@Param("days") String days);

    void unused(@Param("x") String x);

    void deep(@Param("v") String v);

    void shared(@Param("col") String col);

    void bothEnum(@Param("col") String col);
}
