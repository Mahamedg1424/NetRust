package com.netrust.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileExportScopeTest {
    private val profiles = listOf(
        SavedProfile(1L, "Riyadh", "{}", group = "Work"),
        SavedProfile(2L, "Cairo", "{}", group = "Work"),
        SavedProfile(3L, "Personal", "{}", group = "Family"),
    )

    @Test fun singleScopeSelectsExactlyOneProfile() {
        assertEquals(listOf(1L), ProfileExportScope.Single(1L).select(profiles).map { it.id })
        assertTrue(ProfileExportScope.Single(99L).select(profiles).isEmpty())
        assertEquals("Riyadh.nr", ProfileExportScope.Single(1L).suggestedFileName(profiles))
    }

    @Test fun groupScopeNeverLeaksOtherGroupsAndEmptySelectionIsRejected() {
        assertEquals(listOf(1L, 2L), ProfileExportScope.Group("Work").select(profiles).map { it.id })
        assertEquals(listOf(3L), ProfileExportScope.Group("Family").select(profiles).map { it.id })
        assertTrue(ProfileExportScope.Group("Missing").select(profiles).isEmpty())
        assertEquals(listOf(2L), ProfileExportFiles.selected(profiles, setOf(2L)).map { it.id })
        assertTrue(ProfileExportFiles.selected(profiles, emptySet()).isEmpty())
    }

    @Test fun fileNamePreservesArabicAndStripsTraversalAndReservedPunctuation() {
        assertEquals("سيرفر-الرياض.nr", ProfileExportFiles.fileName("سيرفر الرياض"))
        for (hostile in listOf("../../etc/passwd", "..\\..\\Windows\\system32", "a<b>c:d\"e|f?g*h", "CON")) {
            val name = ProfileExportFiles.fileName(hostile)
            assertTrue(name.endsWith(".nr"))
            assertFalse(name.contains('/') || name.contains('\\') || name.contains(".."))
            assertFalse(name.any { it in "<>:\"|?*" })
        }
        assertEquals("_CON.nr", ProfileExportFiles.fileName("CON"))
        assertEquals("netrust-export.nr", ProfileExportFiles.fileName(" ... "))
    }
}
