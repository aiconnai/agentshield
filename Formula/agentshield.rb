# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Deterministic, offline security scanner and runtime guard for AI agent tools & MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  version "1.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.0/agentshield-v1.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "e57ff818d2df685b83f8c712548a23163a1b11e30f1e5503920fa194e9370ec8"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.0/agentshield-v1.2.0-x86_64-apple-darwin.tar.gz"
      sha256 "8c7644d5d24944dedea830a9622cc60008484824f865abd4a07bd26b5578a78c"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.0/agentshield-v1.2.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a9f703c5c9a7465af7e9e02a055ee3147ec3e8fd7503d0a9bf33a58ac62c97f9"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.0/agentshield-v1.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "5b66593e9c732711d620c17873d6a114f109c554bd25a111378f3747c0e222cf"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.2.0", shell_output("#{bin}/agentshield --version")
  end
end
