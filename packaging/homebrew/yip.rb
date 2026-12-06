cask "yip" do
  version "0.2.1"
  sha256 :no_check

  url "https://github.com/femboyisp/yip-client/releases/download/v#{version}/YIP-#{version}-macos-universal.dmg"
  name "YIP"
  desc "Post-quantum encrypted mesh VPN client"
  homepage "https://github.com/femboyisp/yip-client"

  livecheck do
    url "https://github.com/femboyisp/yip-client/releases/latest/download/appcast.xml"
    strategy :sparkle, &:short_version
  end

  auto_updates true
  depends_on macos: ">= :sonoma"

  app "YIP.app"

  uninstall quit:       "com.femboyisp.yip",
            launchctl:  "com.femboyisp.yip.yipd"

  zap trash: [
    "~/Library/Application Support/com.femboyisp.yip",
    "~/Library/Caches/com.femboyisp.yip",
    "~/Library/Preferences/com.femboyisp.yip.plist",
  ]
end
