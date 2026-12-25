class Canarywire < Formula
  desc "Little Snitch for AI agents & MCP servers (100% local, zero telemetry)"
  homepage "https://github.com/zt4013/canarywire"
  version "2.0.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-arm64.tar.gz"
      sha256 "6e627dd82ae2a3e0650ea1cd6c33f831098f68c36a430525e3d856f9b72807e3"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-x64.tar.gz"
      sha256 "96a675734a1a231e2e78ae29236bdcbd30172c71d42ecf03d2480b02d6de7142"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-arm64.tar.gz"
      sha256 "6f42c845ceec94bc3b4b808fc421b93114bc59f4328c94e9db18e93cb8bdfc51"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-x64.tar.gz"
      sha256 "5299357a9ddccebba0a18f3c856dcf7790e1ecb982987e5911801a1f7b43606e"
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
