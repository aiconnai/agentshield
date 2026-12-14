# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Offline security scanner and runtime guard for AI agent tools and MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.4/agentshield-v1.2.4-aarch64-apple-darwin.tar.gz"
      sha256 "3eb74cd8be99c94a46e9842b4a7d3071e4472619cc1981a2005e96acb0622404"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.4/agentshield-v1.2.4-x86_64-apple-darwin.tar.gz"
      sha256 "f26797398a775ffd6e2521c2331009ce0e49cee118086cfbca912850d9f1e66d"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.4/agentshield-v1.2.4-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "70f577366b71810d60696b5185737329269e43024878744253ff70dd5a27b0e7"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.4/agentshield-v1.2.4-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "bb0b146fc95a8514fdf429a40c51fba979129a68cec8515d7616f1b36f93ede4"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.2.4", shell_output("#{bin}/agentshield --version")
  end
end
