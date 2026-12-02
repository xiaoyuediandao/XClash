cask "xclash" do
  version "VERSION"

  on_macos do
    arch arm: "arm64", intel: "amd64"

    sha256 arm:   "ARM_SHA256",
           intel: "AMD_SHA256"

    url "https://github.com/xiaoyuediandao/XClash/releases/download/v#{version}/XClash-#{version}-macos-#{arch}.dmg"
  end

  name "XClash"
  desc "Multi-platform proxy client based on ClashMeta"
  homepage "https://github.com/xiaoyuediandao/XClash"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on :macos

  app "XClash.app"

  postflight_steps do
    run "/usr/bin/xattr",
        args:           ["-rd", "com.apple.quarantine", "{{appdir}}/XClash.app"],
        writable_paths: ["XClash.app"],
        writable_base:  :appdir
  end

  uninstall quit: "com.follow.clash"

  zap trash: [
    "~/Library/Application Support/com.follow.clash",
    "~/Library/Caches/com.follow.clash",
    "~/Library/Preferences/com.follow.clash.plist",
    "~/Library/Saved Application State/com.follow.clash.savedState",
  ]
end
