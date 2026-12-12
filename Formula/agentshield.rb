# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Offline security scanner and runtime guard for AI agent tools and MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.2/agentshield-v1.2.2-aarch64-apple-darwin.tar.gz"
      sha256 "e56a7405868814859b0a6a70d56569338b0a505f784eb451ba53115c89d8855c"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.2/agentshield-v1.2.2-x86_64-apple-darwin.tar.gz"
      sha256 "e578ba28da3ef7ec2ce3d68a0d4b21de0c650ca6a1c6d985a31a50af7ef81237"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.2/agentshield-v1.2.2-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9da602d8cfe830866e8656d9a5aef26bfeca4324793b48dd5e21d75179e19591"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.2/agentshield-v1.2.2-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b8b72d14199b33400cb43289f14c9a04d71d97a454fd1a10ab3dcc0a70cf9562"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.2.2", shell_output("#{bin}/agentshield --version")
  end
end
