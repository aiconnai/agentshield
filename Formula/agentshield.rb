# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Deterministic, offline security scanner and runtime guard for AI agent tools & MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  version "1.2.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.1/agentshield-v1.2.1-aarch64-apple-darwin.tar.gz"
      sha256 "a9f2ac8afbc9e7be0b8dfc1234cbdbb5261b7be521c5479b58e209defcdf55db"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.1/agentshield-v1.2.1-x86_64-apple-darwin.tar.gz"
      sha256 "1e3887c53f590f684b29dd7f5a18ea932afd4c88cee46a88af3e182a1bd4f6db"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.1/agentshield-v1.2.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "612f08be6c43f547798e684aac663ac0709e90f55ac8d2d112fe242921aa51be"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.2.1/agentshield-v1.2.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "20d443e6b19a30009f2ebc20357467a3fbee1223f73b96791434f948199604f9"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.2.1", shell_output("#{bin}/agentshield --version")
  end
end
