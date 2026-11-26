package local.xguard.mobile

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class MainActivity : FlutterFragmentActivity() {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val MAX_SIGNING_PAYLOAD_LEN = 4096
        private val ALLOWED_SIGNING_PREFIXES = listOf(
            "xguard-hwkey-register-v1\n",
            "xguard-hwkey-rotate-v1\n",
            "xguard-posture-report-v1\n",
            "xguard-posture-connect-v2\n",
            "xguard-mfa-start-v2\n",
        )
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        // XGuard device posture: read-only facts, no permission needed.
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "local.xguard.mobile/posture")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "facts" -> result.success(postureFacts())
                    "installedApps" -> {
                        val packages = call.argument<List<String>>("packages") ?: emptyList()
                        result.success(installedApps(packages))
                    }
                    else -> result.notImplemented()
                }
            }

        // XGuard Wave B: hardware-backed ECDSA P-256 device identity (StrongBox / TEE).
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "local.xguard.mobile/hwkey")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "keyInfo" -> {
                        val instanceId = call.argument<String>("instanceId")
                        if (instanceId.isNullOrBlank()) {
                            result.error("INVALID_ARGS", "instanceId is required", null)
                            return@setMethodCallHandler
                        }
                        runCatching { hardwareKeyInfo(instanceId) }
                            .onSuccess { result.success(it) }
                            .onFailure {
                                result.error("HWKEY_ERROR", it.message ?: "keyInfo failed", null)
                            }
                    }
                    "ensureKey" -> {
                        val instanceId = call.argument<String>("instanceId")
                        val challenge = call.argument<String>("attestationChallenge")
                        val forceNew = call.argument<Boolean>("forceNew") ?: false
                        if (instanceId.isNullOrBlank()) {
                            result.error("INVALID_ARGS", "instanceId is required", null)
                            return@setMethodCallHandler
                        }
                        runCatching { ensureHardwareKey(instanceId, challenge, forceNew) }
                            .onSuccess { result.success(it) }
                            .onFailure {
                                result.error("HWKEY_ERROR", it.message ?: "ensureKey failed", null)
                            }
                    }
                    "sign" -> {
                        val instanceId = call.argument<String>("instanceId")
                        val payload = call.argument<ByteArray>("payload")
                        if (instanceId.isNullOrBlank() || payload == null) {
                            result.error("INVALID_ARGS", "instanceId and payload are required", null)
                            return@setMethodCallHandler
                        }
                        if (!isAllowedSigningPayload(payload)) {
                            result.error(
                                "DISALLOWED_PAYLOAD",
                                "payload exceeds bounds or lacks an allowed XGuard prefix",
                                null,
                            )
                            return@setMethodCallHandler
                        }
                        runCatching { signWithHardwareKey(instanceId, payload) }
                            .onSuccess { result.success(it) }
                            .onFailure {
                                result.error("HWKEY_ERROR", it.message ?: "sign failed", null)
                            }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun isAllowedSigningPayload(payload: ByteArray): Boolean {
        if (payload.isEmpty() || payload.size > MAX_SIGNING_PAYLOAD_LEN) return false
        val text = String(payload, StandardCharsets.UTF_8)
        return ALLOWED_SIGNING_PREFIXES.any { text.startsWith(it) }
    }

    private fun keyAlias(instanceId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(instanceId.toByteArray(StandardCharsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }.take(32)
        return "xguard_hwkey_$hex"
    }

    private fun buildKeyMap(
        ks: KeyStore,
        alias: String,
        strongBoxAttempted: Boolean?,
    ): Map<String, Any?> {
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: error("AndroidKeyStore entry missing for alias $alias")
        val chain = ks.getCertificateChain(alias)
            ?: arrayOf(ks.getCertificate(alias) ?: error("Missing certificate for $alias"))
        val spkiDer = chain[0].publicKey.encoded
        val backing = detectBacking(entry.privateKey, strongBoxAttempted == true)
        val out = mutableMapOf<String, Any?>(
            "publicKeySpkiB64" to Base64.encodeToString(spkiDer, Base64.NO_WRAP),
            "backing" to backing,
        )
        if (chain.size > 1) {
            out["attestation"] = mapOf(
                "format" to "android_key_attestation",
                "certificateChainB64" to chain.map { Base64.encodeToString(it.encoded, Base64.NO_WRAP) },
            )
        }
        return out
    }

    private fun hardwareKeyInfo(instanceId: String): Map<String, Any?>? {
        val alias = keyAlias(instanceId)
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) return null
        return buildKeyMap(ks, alias, strongBoxAttempted = null)
    }

    private fun ensureHardwareKey(
        instanceId: String,
        attestationChallenge: String?,
        forceNew: Boolean = false,
    ): Map<String, Any?> {
        val alias = keyAlias(instanceId)
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (forceNew && ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
            ks.load(null)
        }
        var strongBoxAttempted: Boolean? = null
        if (!ks.containsAlias(alias)) {
            val usedFallback = !generateEcKey(alias, attestationChallenge, preferStrongBox = true)
            if (usedFallback) {
                generateEcKey(alias, attestationChallenge, preferStrongBox = false)
            }
            strongBoxAttempted = !usedFallback
            ks.load(null)
        }
        return buildKeyMap(ks, alias, strongBoxAttempted)
    }

    private fun generateEcKey(
        alias: String,
        attestationChallenge: String?,
        preferStrongBox: Boolean,
    ): Boolean {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && !attestationChallenge.isNullOrEmpty()) {
            builder.setAttestationChallenge(attestationChallenge.toByteArray(StandardCharsets.UTF_8))
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && preferStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        return try {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            kpg.initialize(builder.build())
            kpg.generateKeyPair()
            true
        } catch (e: StrongBoxUnavailableException) {
            if (!preferStrongBox) throw e
            false
        } catch (e: ProviderException) {
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                false
            } else {
                throw e
            }
        }
    }

    private fun detectBacking(privateKey: java.security.PrivateKey, strongBoxAttempted: Boolean): String {
        val info = runCatching {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            factory.getKeySpec(privateKey, KeyInfo::class.java)
        }.getOrNull() ?: return "tee"

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                else -> "software"
            }
        }
        @Suppress("DEPRECATION")
        return when {
            !info.isInsideSecureHardware -> "software"
            strongBoxAttempted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> "strongbox"
            else -> "tee"
        }
    }

    private fun signWithHardwareKey(instanceId: String, payload: ByteArray): String {
        val alias = keyAlias(instanceId)
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            error("Hardware key missing")
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: error("Hardware key entry missing")
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(entry.privateKey)
            update(payload)
        }.sign()
        return Base64.encodeToString(sig, Base64.NO_WRAP)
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

    private fun installedApps(packages: List<String>): Map<String, Map<String, Any>> {
        val out = mutableMapOf<String, Map<String, Any>>()
        val pm = packageManager ?: return out
        for (raw in packages.take(100)) {
            val pkg = raw.trim()
            if (pkg.isEmpty() || pkg.length > 255) continue
            runCatching {
                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    PackageManager.GET_SIGNING_CERTIFICATES
                } else {
                    @Suppress("DEPRECATION")
                    PackageManager.GET_SIGNATURES
                }
                @Suppress("DEPRECATION")
                val info = pm.getPackageInfo(pkg, flags)
                val signers = mutableListOf<String>()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val signingInfo = info.signingInfo
                    if (signingInfo != null) {
                        val certs = if (signingInfo.hasMultipleSigners()) {
                            signingInfo.apkContentsSigners
                        } else {
                            signingInfo.signingCertificateHistory
                        }
                        if (certs != null) {
                            for (cert in certs) {
                                val digest = MessageDigest.getInstance("SHA-256")
                                    .digest(cert.toByteArray())
                                signers.add(digest.joinToString("") { "%02x".format(it) })
                            }
                        }
                    }
                } else {
                    @Suppress("DEPRECATION")
                    val sigs = info.signatures
                    if (sigs != null) {
                        for (sig in sigs) {
                            val digest = MessageDigest.getInstance("SHA-256")
                                .digest(sig.toByteArray())
                            signers.add(digest.joinToString("") { "%02x".format(it) })
                        }
                    }
                }
                out[pkg] = mapOf(
                    "version" to (info.versionName ?: ""),
                    "signers" to signers,
                )
            }
        }
        return out
    }
}
