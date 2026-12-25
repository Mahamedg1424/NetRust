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

    @Test fun exportPayloadWrapsSingleMultiAndGroupProfilesAsObjectArrayNotStrings() {
        val alpha = """{"id":1,"name":"Alpha","address":"alpha.example.com","port":443}"""
        val beta = """{"id":2,"name":"Beta","address":"beta.example.com","port":8443}"""
        val gamma = """{"id":3,"name":"Gamma","group":"Work","address":"gamma.example.com","port":443}"""

        val single = ProfileExportPayload.arrayFromProfileJson(listOf(alpha))
        assertTrue(single.startsWith("[{") && single.endsWith("}]"))
        assertFalse(single.contains("\"{\\\"id\\\":"))

        val multi = ProfileExportPayload.arrayFromProfileJson(listOf(alpha, beta))
        assertEquals("[$alpha,$beta]", multi)

        val group = ProfileExportPayload.arrayFromProfileJson(listOf(alpha, gamma))
        assertEquals("[$alpha,$gamma]", group)

        for (nonObject in listOf("", "just text", "\"quoted\"", "[$alpha]", "123")) {
            try {
                ProfileExportPayload.arrayFromProfileJson(listOf(nonObject))
                throw AssertionError("expected IllegalArgumentException for $nonObject")
            } catch (expected: IllegalArgumentException) {
                // Expected: non-object payloads never cross the FFI boundary.
            }
        }
        assertTrue(ProfileExportPayload.isObjectArrayShape(single))
        assertFalse(ProfileExportPayload.isObjectArrayShape(alpha))
        assertFalse(ProfileExportPayload.isObjectArrayShape("[]"))
    }

    @Test fun cleanExportAndImportErrorsStripUniFfiPrefixesAndInvalidProfileWrapper() {
        val variants = listOf(
            "uniffi.netrust_ffi.FfiException\$InvalidProfile: invalid profile: profile export JSON must be an array of profiles",
            "FfiException\$InvalidProfile: invalid profile: profile export JSON must be an array of profiles",
            "uniffi.netrust_ffi.FfiException\$InvalidProfile: invalid profile: profile export JSON must be an array of profiles <- invalid profile: profile export JSON must be an array of profiles",
        )
        for (raw in variants) {
            for (cleaned in listOf(ProfilePickerPolicy.cleanExportError(raw), ProfilePickerPolicy.cleanImportError(raw))) {
                assertFalse(cleaned.contains("FfiException"))
                assertFalse(cleaned.contains("\$InvalidProfile"))
                assertFalse(cleaned.contains("uniffi", ignoreCase = true))
                assertFalse(cleaned.contains("invalid profile:", ignoreCase = true))
                assertFalse(cleaned.contains("must be an array of profiles"))
                assertTrue(cleaned.length in 10..240)
            }
        }

        val wrongPw = ProfilePickerPolicy.cleanImportError(
            "uniffi.netrust_ffi.FfiException\$InvalidProfile: invalid profile: wrong password, or the profile file has been modified",
        )
        assertEquals("Wrong password, or the profile file has been modified", wrongPw)

        val longRaw = "uniffi.netrust_ffi.FfiException\$InvalidProfile: invalid profile: " + "x".repeat(600)
        val bounded = ProfilePickerPolicy.cleanExportError(longRaw)
        assertTrue(bounded.length <= 240)
        assertFalse(bounded.contains("FfiException"))
    }
}
