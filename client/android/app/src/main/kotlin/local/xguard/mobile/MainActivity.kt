package local.xguard.mobile

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.provider.Settings
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        // XGuard device posture: read-only facts, no permission needed.
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "local.xguard.mobile/posture")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "facts" -> result.success(postureFacts())
                    else -> result.notImplemented()
                }
            }
    }

    private fun postureFacts(): Map<String, Any?> {
        val keyguard = getSystemService(KeyguardManager::class.java)
        val policy = getSystemService(DevicePolicyManager::class.java)
        return mapOf(
            "deviceSecure" to runCatching { keyguard?.isDeviceSecure }.getOrNull(),
            "encryptionStatus" to runCatching { policy?.storageEncryptionStatus }.getOrNull(),
            "managed" to runCatching { managed(policy) }.getOrNull(),
            "developerOptions" to globalFlag(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
            "adb" to globalFlag(Settings.Global.ADB_ENABLED),
        )
    }

    /// A work profile or a device owner: an active admin that is the device owner or the
    /// profile owner of this profile (an app in a work profile runs in the managed profile).
    private fun managed(policy: DevicePolicyManager?): Boolean? {
        policy ?: return null
        val admins = policy.activeAdmins ?: return false
        return admins.any {
            policy.isDeviceOwnerApp(it.packageName) || policy.isProfileOwnerApp(it.packageName)
        }
    }

    private fun globalFlag(name: String): Boolean? =
        runCatching { Settings.Global.getInt(contentResolver, name, 0) != 0 }.getOrNull()
}
