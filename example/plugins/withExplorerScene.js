// The SDK 55 template creates a window in AppDelegate. Hosts linked with
// the iOS 27 SDK must also connect it to a scene. Keep this template-specific
// setup in the explorer so the library never changes a consumer's lifecycle.
const { withAppDelegate, withInfoPlist } = require('@expo/config-plugins');

const sceneDelegate = `
import UIKit

@objc(ExplorerSceneDelegate)
final class ExplorerSceneDelegate: UIResponder, UIWindowSceneDelegate {
  var window: UIWindow?

  func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
             options connectionOptions: UIScene.ConnectionOptions) {
    guard let windowScene = scene as? UIWindowScene,
          let delegate = UIApplication.shared.delegate as? AppDelegate else { return }
    window = delegate.window
    window?.windowScene = windowScene
    window?.makeKeyAndVisible()
    self.scene(scene, openURLContexts: connectionOptions.urlContexts)
  }

  // Forward the Expo development client's launch and reload URLs.
  func scene(_ scene: UIScene, openURLContexts contexts: Set<UIOpenURLContext>) {
    let app = UIApplication.shared
    guard let delegate = app.delegate as? AppDelegate else { return }
    for context in contexts {
      _ = delegate.application(app, open: context.url, options: [:])
    }
  }
}
`;

module.exports = function withExplorerScene(config) {
  config = withInfoPlist(config, (mod) => {
    mod.modResults.UIApplicationSceneManifest = {
      UIApplicationSupportsMultipleScenes: false,
      UISceneConfigurations: {
        UIWindowSceneSessionRoleApplication: [
          {
            UISceneConfigurationName: 'Explorer',
            UISceneDelegateClassName: 'ExplorerSceneDelegate',
          },
        ],
      },
    };
    return mod;
  });

  return withAppDelegate(config, (mod) => {
    if (!mod.modResults.contents.includes('@objc(ExplorerSceneDelegate)')) {
      mod.modResults.contents += sceneDelegate;
    }
    return mod;
  });
};
