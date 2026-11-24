import Flutter
import UIKit
import flutter_local_notifications

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // This is required to make any communication available in the action isolate.
    FlutterLocalNotificationsPlugin.setPluginRegistrantCallback { (registry) in
      GeneratedPluginRegistrant.register(with: registry)
    }

    UNUserNotificationCenter.current().delegate = self as? UNUserNotificationCenterDelegate

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // XGuard device posture: read-only facts. An MDM that manages the app delivers a managed
    // app configuration under this key; its presence means the app (and so the device) is
    // managed.
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "XGuardPosture") {
      let channel = FlutterMethodChannel(
        name: "local.xguard.mobile/posture", binaryMessenger: registrar.messenger())
      channel.setMethodCallHandler { call, result in
        switch call.method {
        case "facts":
          let managed =
            UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed") != nil
          result(["managedAppConfig": managed])
        default:
          result(FlutterMethodNotImplemented)
        }
      }
    }
  }
}
