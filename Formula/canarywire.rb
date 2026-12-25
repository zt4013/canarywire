class Canarywire < Formula
  desc "Little Snitch for AI agents & MCP servers (100% local, zero telemetry)"
  homepage "https://github.com/zt4013/canarywire"
  version "0.7.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-arm64.tar.gz"
      # Replace with the matching sha256 from SHA256SUMS.txt after Release workflow completes
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-x64.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_X64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-x64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X64_SHA256"
    end
  end

  def install
    bin.install "canarywire"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/canarywire --version")
    assert_match "CANARYWIRE", shell_output("#{bin}/canarywire scan --demo --ascii")
  end
end
