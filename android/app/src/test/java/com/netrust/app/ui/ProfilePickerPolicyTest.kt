package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfilePickerPolicyTest {
    @Test fun pickerFailureClassificationSelectsCorrectFallbackByApiLevel() {
        assertTrue(ProfilePickerPolicy.isPickerUnavailableExceptionClass("ActivityNotFoundException"))
        assertTrue(ProfilePickerPolicy.isPickerUnavailableExceptionClass("SecurityException"))
        assertFalse(ProfilePickerPolicy.isPickerUnavailableExceptionClass("IllegalStateException"))

        assertEquals(
            ProfilePickerPolicy.SaveRoute.SAF_DOCUMENT_PICKER,
            ProfilePickerPolicy.saveRoute(sdkInt = 35, pickerUsable = true),
        )
        assertEquals(
            ProfilePickerPolicy.SaveRoute.MEDIA_STORE_DOWNLOADS,
            ProfilePickerPolicy.saveRoute(sdkInt = 29, pickerUsable = false),
        )
        assertEquals(
            ProfilePickerPolicy.SaveRoute.MEDIA_STORE_DOWNLOADS,
            ProfilePickerPolicy.saveRoute(sdkInt = 35, pickerUsable = false),
        )
        assertEquals(
            ProfilePickerPolicy.SaveRoute.APP_DOWNLOADS_AND_SHARE,
            ProfilePickerPolicy.saveRoute(sdkInt = 28, pickerUsable = false),
        )
        assertEquals(
            ProfilePickerPolicy.SaveRoute.APP_DOWNLOADS_AND_SHARE,
            ProfilePickerPolicy.saveRoute(sdkInt = 26, pickerUsable = false),
        )
    }

    @Test fun safeArchiveFileNameNormalizesSuffixAndBlocksTraversal() {
        assertEquals("netrust-profiles.nr", ProfilePickerPolicy.safeArchiveFileName("netrust-profiles.nr"))
        assertEquals("netrust-profiles.nr", ProfilePickerPolicy.safeArchiveFileName("netrust-profiles.NR"))
        assertEquals("Cairo-work.nr", ProfilePickerPolicy.safeArchiveFileName("Cairo work"))
        for (hostile in listOf("../../etc/passwd.nr", "..\\..\\secret.NR", "a<b>:c?.nr", "CON.nr")) {
            val safe = ProfilePickerPolicy.safeArchiveFileName(hostile)
            assertTrue(safe.endsWith(".nr"))
            assertFalse(safe.dropLast(3).contains(".nr", ignoreCase = true))
            assertFalse(safe.contains('/') || safe.contains('\\') || safe.contains(".."))
            assertFalse(safe.any { it in "<>:\"|?*" })
        }
    }

    @Test fun friendlyMessagesNeverContainRawIntentOrActivityNotFoundText() {
        val rawPickerFailure =
            "Could not open the file picker: android.content.ActivityNotFoundException: " +
                "No Activity found to handle Intent { act=android.intent.action.CREATE_DOCUMENT " +
                "typ=application/octet-stream (has extras) }"
        val cleaned = ProfilePickerPolicy.cleanExportError(rawPickerFailure)
        assertFalse(cleaned.contains("Intent {"))
        assertFalse(cleaned.contains("ActivityNotFoundException"))
        assertFalse(cleaned.contains("android.content."))
        assertEquals(ProfilePickerPolicy.friendlyPickerUnavailableMessage(), cleaned)

        assertEquals(
            "Saved to Downloads/NetRust/work-1.nr",
            ProfilePickerPolicy.formatMediaStoreSavedMessage("work-1.nr"),
        )
        assertTrue(ProfilePickerPolicy.formatAppDownloadsSavedMessage("work-1.nr").contains("Share"))

        val rawIo = "java.io.FileNotFoundException: content://com.example.docs/document/1 no such file"
        val cleanIo = ProfilePickerPolicy.cleanImportError(rawIo)
        assertFalse(cleanIo.contains("java.io."))
        assertTrue(cleanIo.startsWith("FileNotFoundException"))

        assertEquals("*/*", ProfilePickerPolicy.getContentFallbackMime(isImage = false))
        assertEquals("image/*", ProfilePickerPolicy.getContentFallbackMime(isImage = true))
        assertFalse(ProfilePickerPolicy.friendlyExportFallbackFailedMessage().contains("Exception"))
    }
}
