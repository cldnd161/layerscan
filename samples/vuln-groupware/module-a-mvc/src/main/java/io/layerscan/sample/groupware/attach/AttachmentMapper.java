package io.layerscan.sample.groupware.attach;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface AttachmentMapper {

    AttachmentVO selectAttachment(@Param("attachNo") long attachNo);

    int updateMetadata(AttachmentVO attachment);
}
