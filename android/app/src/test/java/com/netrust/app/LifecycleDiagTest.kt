package com.netrust.app

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LifecycleDiagTest {
    @Test
    fun boundedDiagExecutorDropsOldestInsteadOfGrowingOrBlockingCaller() {
        val executor = boundedDiagExecutor(queueCapacity = 4)
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        try {
            executor.execute {
                started.countDown()
                release.await()
            }
            assertTrue("worker started", started.await(2, TimeUnit.SECONDS))
            val ran = AtomicInteger(0)
            repeat(50) {
                executor.execute { ran.incrementAndGet() }
            }
            // Queue never exceeds 4 entries and the caller never ran a task.
            assertTrue("queued tasks bounded: ${executor.queue.size}", executor.queue.size <= 4)
            assertEquals(0, ran.get())
            release.countDown()
            executor.shutdown()
            assertTrue("executor drained", executor.awaitTermination(5, TimeUnit.SECONDS))
            assertTrue("newest tasks still ran", ran.get() in 1..4)
        } finally {
            release.countDown()
            executor.shutdownNow()
        }
    }
}
