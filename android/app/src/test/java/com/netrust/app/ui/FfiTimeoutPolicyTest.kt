package com.netrust.app.ui

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class FfiTimeoutPolicyTest {
    @Test fun runFfiIoDetachesSlowCallAndReturnsCompletedValue() = runBlocking {
        val timedOut = runFfiIo(50L) {
            Thread.sleep(300L)
            "late"
        }
        assertNull(timedOut)

        val completed = runFfiIo(1_000L) { "ok" }?.getOrThrow()
        assertEquals("ok", completed)
    }

    @Test fun timedOutCallBecomesFailureWithMessage() {
        val outcome: Result<String>? = null
        val normalized = outcome.orTimeout("Timed out while testing.")
        assertTrue(normalized.isFailure)
        assertEquals("Timed out while testing.", normalized.exceptionOrNull()?.message)
    }

    @Test fun completedCallKeepsSuccessOrOriginalFailure() {
        val success = Result.success("ok").orTimeout("unused")
        assertEquals("ok", success.getOrThrow())

        val original = IllegalStateException("native failed")
        val failure = Result.failure<String>(original).orTimeout("unused")
        assertTrue(failure.isFailure)
        assertSame(original, failure.exceptionOrNull())
    }

    @Test fun timeoutBudgetsStayFiniteAndBounded() {
        for (budget in listOf(
            PROFILE_PARSE_TIMEOUT_MS,
            PROFILE_BATCH_PARSE_TIMEOUT_MS,
            PROFILE_PING_TIMEOUT_MS,
            FREE_NODES_LOCAL_TIMEOUT_MS,
            FREE_NODES_REFRESH_TIMEOUT_MS,
            FREE_NODES_PING_TIMEOUT_MS,
        )) {
            assertTrue(budget in UI_JNI_TIMEOUT_MS..60_000L)
        }
        assertTrue(PROFILE_PARSE_TIMEOUT_MS <= PROFILE_BATCH_PARSE_TIMEOUT_MS)
        assertTrue(FREE_NODES_REFRESH_TIMEOUT_MS > PROFILE_PING_TIMEOUT_MS)
    }
}
