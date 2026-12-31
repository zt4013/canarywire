class Canarywire < Formula
  desc "Little Snitch for AI agents & MCP servers (100% local, zero telemetry)"
  homepage "https://github.com/zt4013/canarywire"
  version "3.0.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-arm64.tar.gz"
      sha256 "10bb984f606153114151e189e259fdcae34a982b134ac8f8972ac35a78d0333d"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-x64.tar.gz"
      sha256 "b4115d33a3e77b622971183e5b8a7df7f7997a08700f810570c8a1d60199171f"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-arm64.tar.gz"
      sha256 "8b702243328fe0acc00344262a41d0db9ca493c48f05e6ecf6a6007126bf51a3"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-x64.tar.gz"
      sha256 "ddb0cfe69490b60eb9333ce29272eba6fbbefd866a088aab8dd606328fbe54dc"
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
