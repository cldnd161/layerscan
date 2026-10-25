package io.layerscan.sample.groupware.attach;

import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import javax.imageio.ImageIO;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.FileCopyUtils;

@Service
public class AttachmentService {

    private static final int THUMBNAIL_WIDTH = 160;

    @Autowired
    private AttachmentMapper attachmentMapper;

    @Value("${attach.base-dir}")
    private String baseDir;

    @Value("${attach.backup-dir}")
    private String backupDir;

    public AttachmentVO getAttachment(long attachNo) {
        return attachmentMapper.selectAttachment(attachNo);
    }

    /**
     * 첨부파일 내용을 출력 스트림으로 보낸다.
     */
    public void download(AttachmentVO attach, OutputStream out) throws IOException {
        InputStream in = null;
        try {
            in = new FileInputStream(storedFile(attach));
            writeContent(in, out);
        } finally {
            if (in != null) {
                in.close();
            }
        }
    }

    /**
     * 저장된 첨부파일을 다시 읽어 형식·체크섬·줄 수를 갱신하고, 썸네일과 백업본을 만든다.
     */
    public void refreshMetadata(AttachmentVO attach) throws IOException {
        File file = storedFile(attach);

        attach.setFileType(detectFileType(file));
        attach.setChecksum(calculateChecksum(file));

        if ("PNG".equals(attach.getFileType()) || "JPEG".equals(attach.getFileType())) {
            createThumbnail(file, new File(baseDir, "thumb/" + attach.getStoredName() + ".png"));
        }
        if (attach.getContentType() != null && attach.getContentType().startsWith("text/")) {
            attach.setLineCount(countLines(file));
        }

        backup(file, new File(backupDir, attach.getStoredName()));
        attachmentMapper.updateMetadata(attach);
    }

    private File storedFile(AttachmentVO attach) {
        return new File(baseDir, attach.getStoredName());
    }

    private void writeContent(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
        out.flush();
    }

    private String detectFileType(File file) throws IOException {
        byte[] header = new byte[4];
        int read;
        try (FileInputStream in = new FileInputStream(file)) {
            read = in.read(header);
        }
        if (read >= 4 && (header[0] & 0xFF) == 0x89 && header[1] == 'P' && header[2] == 'N' && header[3] == 'G') {
            return "PNG";
        }
        if (read >= 3 && (header[0] & 0xFF) == 0xFF && (header[1] & 0xFF) == 0xD8 && (header[2] & 0xFF) == 0xFF) {
            return "JPEG";
        }
        if (read >= 4 && header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F') {
            return "PDF";
        }
        return "ETC";
    }

    private String calculateChecksum(File file) throws IOException {
        FileInputStream in = new FileInputStream(file);
        MessageDigest digest = sha256();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            digest.update(buffer, 0, read);
        }
        in.close();
        return toHex(digest.digest());
    }

    private void createThumbnail(File source, File target) throws IOException {
        BufferedImage image = ImageIO.read(new FileInputStream(source));
        if (image == null) {
            return;
        }
        int height = Math.max(1, image.getHeight() * THUMBNAIL_WIDTH / image.getWidth());
        BufferedImage thumbnail = new BufferedImage(THUMBNAIL_WIDTH, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = thumbnail.createGraphics();
        try {
            graphics.drawImage(image.getScaledInstance(THUMBNAIL_WIDTH, height, Image.SCALE_SMOOTH), 0, 0, null);
        } finally {
            graphics.dispose();
        }
        target.getParentFile().mkdirs();
        ImageIO.write(thumbnail, "png", target);
    }

    private int countLines(File file) throws IOException {
        byte[] content = Files.readAllBytes(file.toPath());
        String text = new String(content, StandardCharsets.UTF_8);
        if (text.isEmpty()) {
            return 0;
        }
        return text.split("\r\n|\r|\n", -1).length;
    }

    private void backup(File source, File target) throws IOException {
        target.getParentFile().mkdirs();
        FileCopyUtils.copy(source, target);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
