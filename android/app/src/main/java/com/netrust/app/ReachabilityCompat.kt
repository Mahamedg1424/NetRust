package com.netrust.app

import android.annotation.SuppressLint
import android.os.Build
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import java.lang.ref.Reference

/**
 * API-safe replacement for java.lang.ref.Reference.reachabilityFence (API 28+).
 *
 * UniFFI-generated Kotlin calls Reference.reachabilityFence from
 * uniffiCloneHandle; that method does not exist on API 24-27. The API-28 call
 * lives in a separate, non-merged class so ART on older releases never has to
 * resolve java.lang.ref.Reference.reachabilityFence while verifying callers.
 */
@Keep
object ReachabilityCompat {
    @Volatile
    private var sink: Any? = null

    @JvmStatic
    fun keepAlive(ref: Any?) {
        keepAlive(ref, Build.VERSION.SDK_INT)
    }

    @SuppressLint("NewApi") // sdkInt is Build.VERSION.SDK_INT at the public entry point.
    internal fun keepAlive(ref: Any?, sdkInt: Int) {
        if (ref == null) return
        if (sdkInt >= Build.VERSION_CODES.P) {
            Api28Reachability.fence(ref)
            return
        }
        // Volatile writes are observable side effects that D8/R8 cannot drop;
        // clearing immediately avoids retaining the object after the call.
        sink = ref
        sink = null
    }
}

@Keep
internal object Api28Reachability {
    @RequiresApi(Build.VERSION_CODES.P)
    @JvmStatic
    fun fence(ref: Any) {
        Reference.reachabilityFence(ref)
    }
}
