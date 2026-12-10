class Ghostkey < Formula
  desc "Credential firewall for AI agents — agents send the ghost, servers get the key"
  homepage "https://github.com/jhaji2911/GhostKey"
  version "0.2.0"

  on_macos do
    on_arm do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.2.0/ghostkey-darwin-arm64"
      sha256 "2a07b1264ef78e3e54abb2ec63f3f9fc474c7a547c4afc160e2f561758cd395f"
    end
    on_intel do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.2.0/ghostkey-darwin-amd64"
      sha256 "87efa7fafe67df193afd27aabe2d9eb72b8fad09c8b550171c5da1dcf441e041"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.2.0/ghostkey-linux-arm64"
      sha256 "3f673f4ce9a33f39f7e9290a4997a9ab76df9cf6ab10fbab0bd22773d250f097"
    end
    on_intel do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.2.0/ghostkey-linux-amd64"
      sha256 "12fd4a914df5afdce83bd0f633ed620f359d6648cf248f8d1f8c017f000d5e25"
    end
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    platform = OS.mac? ? "darwin" : "linux"
    bin.install "ghostkey-#{platform}-#{arch}" => "ghostkey"
  end

  def post_install
    puts ""
    puts "  Next steps:"
    puts "  1. Add your first credential: ghostkey vault add GHOST::openai"
    puts "  2. Run your agent: ghostkey wrap -- python agent.py"
    puts "  3. Check everything: ghostkey doctor"
    puts ""
  end

  test do
    system "#{bin}/ghostkey", "version"
  end
end
