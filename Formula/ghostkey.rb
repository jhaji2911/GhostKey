class Ghostkey < Formula
  desc "Credential firewall for AI agents — agents send the ghost, servers get the key"
  homepage "https://github.com/jhaji2911/GhostKey"
  version "0.3.0"

  on_macos do
    on_arm do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.3.0/ghostkey-darwin-arm64"
      sha256 "89672da4750ced28c11d95dc8810595e866d4d80f8e4c99ab20f9ade9901deed"
    end
    on_intel do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.3.0/ghostkey-darwin-amd64"
      sha256 "c3947e2ea6d76ba0c9f7f513a49f87baab1c5cdcef5880c9f8a8ca170f095d2b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.3.0/ghostkey-linux-arm64"
      sha256 "2623a58f46c6cbf33e623e39f9e87ff48c077c0bf7a4ccb6a58cb69a121dcf70"
    end
    on_intel do
      url "https://github.com/jhaji2911/GhostKey/releases/download/v0.3.0/ghostkey-linux-amd64"
      sha256 "fc4ccec23594bb2543e4c6a9369cc948fc6c081d6e091cfc4d0c0abc21b4218f"
    end
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    platform = OS.mac? ? "darwin" : "linux"
    bin.install "ghostkey-#{platform}-#{arch}" => "ghostkey"
  end

  def post_install
    puts ""
    puts "  Start your agent through GhostKey:"
    puts "    ghostkey run -- claude"
    puts "  It sets itself up on first use. Status: ghostkey"
    puts ""
  end

  test do
    system "#{bin}/ghostkey", "version"
  end
end
