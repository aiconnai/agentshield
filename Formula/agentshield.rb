# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Deterministic, offline security scanner and runtime guard for AI agent tools & MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  version "1.1.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.1.1/agentshield-v1.1.1-aarch64-apple-darwin.tar.gz"
      sha256 "34fd15a1bc1bc5d98fb614315d2cf461c544ddb4cf2c079c6ff4a057436083cb"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.1.1/agentshield-v1.1.1-x86_64-apple-darwin.tar.gz"
      sha256 "bf9bb86d652d672da133a90ebaff7b5bebcd086482ca6103e2aef1b4dfc24adc"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.1.1/agentshield-v1.1.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "46c72b16e54d703d0c8d3f00433f1476d9ad00186839d78044fc2d9154c81c1e"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.1.1/agentshield-v1.1.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "11a7594ec7ae4c2edffe77e2574eec09dfe91590bf1ba3093999f2bfc69c4ce3"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.1.1", shell_output("#{bin}/agentshield --version")
  end
end
