# Homebrew cask for gmgo. It goes in a tap repository (for example
# uhyunpark/homebrew-gmgo, as Casks/gmgo.rb); then
#   brew install --cask uhyunpark/gmgo/gmgo
# For each release, set `version` and `sha256` (the release workflow prints
# the disk image's SHA-256 in its "Collect" step).
cask "gmgo" do
  version "0.1.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/uhyunpark/gmgo/releases/download/v#{version}/gmgo_#{version}_universal.dmg"
  name "gmgo"
  desc "Local vault for API keys and passwords that AI agents use without seeing them"
  homepage "https://github.com/uhyunpark/gmgo"

  # The app updates itself (Settings > Check for updates), so `brew upgrade`
  # leaves it alone.
  auto_updates true
  depends_on macos: ">= :monterey"

  app "gmgo.app"
  # The CLI the app carries, as `gmgo` on the PATH.
  binary "#{appdir}/gmgo.app/Contents/MacOS/gmgo-cli", target: "gmgo"

  # No `zap`: ~/.gmgo is the encrypted vault, and uninstalling the app must
  # never delete it.
end
