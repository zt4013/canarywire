class Canarywire < Formula
  desc "Little Snitch for AI agents & MCP servers (100% local, zero telemetry)"
  homepage "https://github.com/zt4013/canarywire"
  version "2.0.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-arm64.tar.gz"
      sha256 "beb41026889eb5b2ebf257c8848f15e9f67c402f84848f8b3ecd96f78b1a258c"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-darwin-x64.tar.gz"
      sha256 "34fc3d487c5069ad2d8403daff0f9914b30812a9bb23c965eb032d2384615b50"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-arm64.tar.gz"
      sha256 "4c081d4b13c32a673716dbb639b6135d886bd736e363beecb4d693f5ab03f4d6"
    else
      url "https://github.com/zt4013/canarywire/releases/download/v#{version}/canarywire-linux-x64.tar.gz"
      sha256 "506c9b7c8f7b4c463a5052944f034e01e4f31c5ff5f8476d28781cb21ffffcb3"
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
