package com.netrust.app

import android.app.Application

/**
 * Process-wide lifecycle diagnostics bootstrap. It has no tunnel ownership and
 * never starts, stops, or recreates the VpnService.
 */
class NetRustApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        LifecycleDiag.initialize(this)
    }
}
