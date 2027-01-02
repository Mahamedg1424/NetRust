# Keep legacy release code unoptimized so R8 cannot inline/outline the
# API-28-guarded reachabilityFence call out of Api28Reachability.
-dontoptimize
