# typed: false
# frozen_string_literal: true

class Agentshield < Formula
  desc "Offline security scanner and runtime guard for AI agent tools and MCP servers"
  homepage "https://aiconnai.github.io/agentshield"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.3.2/agentshield-v1.3.2-aarch64-apple-darwin.tar.gz"
      sha256 "1c6091ed54761005feeda8a5ab1e58e34c65d9c6c9f1313cdf4a4100de9eea3a"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.3.2/agentshield-v1.3.2-x86_64-apple-darwin.tar.gz"
      sha256 "406c8c3b752f9e74967b1067b29e4df8963c9472e2408d18142e05643c1351b3"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/aiconnai/agentshield/releases/download/v1.3.2/agentshield-v1.3.2-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "cc5752372f3cfc68876c171a4b652390d2c080969f21196ccdee9a6b736cbdb7"
    else
      url "https://github.com/aiconnai/agentshield/releases/download/v1.3.2/agentshield-v1.3.2-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "298ce437181b07117ddc3170fbf6665ff719a314a93240a1956d4eb6a7e8398b"
    end
  end

  def install
    bin.install "agentshield"
  end

  test do
    assert_match "agentshield 1.3.2", shell_output("#{bin}/agentshield --version")
  end
end
