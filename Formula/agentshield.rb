# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Offline security scanner and runtime guard for AI agent tools and MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.3/agentshield-v1.2.3-aarch64-apple-darwin.tar.gz"
      sha256 "3f4d722f1f6b44c7c0c950e2f6dc0e72cfb1ddaadfb14c7f23a2829961472ec9"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.3/agentshield-v1.2.3-x86_64-apple-darwin.tar.gz"
      sha256 "dbb6c788c2b26f7f772eca1ae732400bab65363ceda0748e95eca90ff1bdaa2a"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.3/agentshield-v1.2.3-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "6b1d8bb84595974ddc836a94a39cd69261a95c3d40a386e974b2b6bcbeef68e9"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.3/agentshield-v1.2.3-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "f696614baeb774513a8adb75f772b9f746cbdd2cd7a8b09eebcf1736aec6aabb"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.2.3", shell_output("#{bin}/agentshield --version")
  end
end
