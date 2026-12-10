# Memory locking and swap exposure

Stronghold stores its 256-bit vault master key in a libsodium guarded allocation (sodium_malloc). The allocation provides guard-page/canary protections, is wiped on sodium_free, and libsodium attempts to lock it with mlock. Stronghold makes a second explicit sodium_mlock call so it can observe success or failure through SecureKey::isMemoryLocked(). This also requests MADV_DONTDUMP on supported Unix systems.

Memory locking is best effort, not a guarantee:

- Operating-system limits such as RLIMIT_MEMLOCK, container policy, or platform support can prevent locking. Stronghold logs a warning and keeps the guarded allocation usable rather than making vault access fail.
- If isMemoryLocked() is false, the master-key allocation may be written to swap. Even when it is true, stack/register copies and other application buffers are not covered by that lock.
- MADV_DONTDUMP is a best-effort request to omit the allocation from process core dumps; it does not protect against privileged memory inspection or every platform's crash-dump mechanism.
- sodium_free wipes and unlocks the guarded allocation when it is released. SecureKey::clear() wipes the key while retaining its allocation.

Stronghold must not try to disable system swap itself. Doing so is a device-wide administrator policy, may require privileges unavailable to Ubuntu Touch apps, and could harm system stability. For devices handling sensitive data, use full-device encryption and encrypted swap where the OS supports it, or disable swap at the operating-system level if appropriate. Hibernation can write RAM to persistent storage and should be disabled where the threat model requires that protection.

Memory locking does not protect passwords, recovery-key strings, Qt-managed copies, stack temporaries, CPU registers, decrypted media, or other process memory. The app continues to minimise those lifetimes and wipe buffers where possible. This is defence in depth, not a substitute for encrypted storage and device-level protection.

Reference: https://doc.libsodium.org/doc/memory_management
