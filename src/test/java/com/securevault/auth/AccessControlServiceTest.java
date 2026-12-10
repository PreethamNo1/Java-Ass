package com.securevault.auth;

import com.securevault.util.FileUtils;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AccessControlServiceTest {

    @Test
    void openAccessWhenPinIsBlank() {
        AccessControlService auth = new AccessControlService("");
        assertFalse(auth.isPinRequired());
        assertTrue(auth.authenticate("", "127.0.0.1"));
        assertTrue(auth.authenticate("anything", "127.0.0.1"));
    }

    @Test
    void pinValidationAllowsMatchAndBlocksMismatch() {
        AccessControlService auth = new AccessControlService("482910");
        assertTrue(auth.isPinRequired());

        assertFalse(auth.authenticate("000000", "192.168.1.50"));
        assertEquals(1, auth.getFailedAttempts());

        assertFalse(auth.authenticate(null, "192.168.1.50"));
        assertEquals(2, auth.getFailedAttempts());

        assertTrue(auth.authenticate("482910", "192.168.1.50"));
        assertEquals(0, auth.getFailedAttempts());
    }

    @Test
    void sanitizeFileNamePreventsPathTraversal() {
        assertEquals("passwd", FileUtils.sanitizeFileName("../../etc/passwd"));
        assertEquals("win.ini", FileUtils.sanitizeFileName("..\\..\\Windows\\win.ini"));
        assertEquals("report_v1.pdf", FileUtils.sanitizeFileName("report:v1.pdf"));
        assertEquals("received_file.bin", FileUtils.sanitizeFileName(".."));
    }
}
