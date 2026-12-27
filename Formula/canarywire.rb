class Canarywire < Formula
  desc "Little Snitch for AI agents & MCP servers (100% local, zero telemetry)"
  homepage "https://github.com/zt4013/canarywire"
  version "2.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-arm64.tar.gz"
      sha256 "a4b4123838adcd5f21c7e80c7c4c3cb6df62690c2ff25244bec1d9ad99b786a8"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-x64.tar.gz"
      sha256 "534c7d38d760d9b7c8ee672f0705d9f69e8aab281516fa7829f00c08bf5907f2"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-arm64.tar.gz"
      sha256 "1c1247a3747b8f01b052c3f52622a009b825fc35b473214e5b1f6d10a44c7871"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-x64.tar.gz"
      sha256 "dac4a18cf34ae2ddfc28207952172782744066957b86b55b1819a1ad327b163c"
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
