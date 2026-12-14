class Wot < Formula
  desc "Distributed, content-addressed, local-first version control CLI"
  homepage "https://github.com/p-j-r/wot"
  version "0.2.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "85683714acf6b9437879e46a6472fc7bf750bb92331f3cbd06ab2a5842357a3f"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "136e32427d8f85d490f54d44ede0d8f645e3f85f25a0aabd30a1f86989dc3ae1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4e10f1232e21729bfe59a3f342325f41e3031d795fc3ec1171dad1a7701a8c74"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "eb2fb9f4e8abdb243a04a40a09f0668b1568fdaad735757b4a1560f4f852fd04"
    end
  end

  def install
    bin.install "bin/wot"
    bin.install "bin/wot-git-shim"

    bash_completion.install "completions/wot.bash" => "wot" if File.exist?("completions/wot.bash")
    zsh_completion.install "completions/_wot" if File.exist?("completions/_wot")
    fish_completion.install "completions/wot.fish" if File.exist?("completions/wot.fish")

    man_files = Dir["man/man1/*.1"]
    man1.install man_files unless man_files.empty?

    doc.install "README.md" if File.exist?("README.md")
    doc.install "AGENTS.md" if File.exist?("AGENTS.md")
    doc.install "SKILL.md" if File.exist?("SKILL.md")
    pkgshare.install "config/workstation.toml.example" if File.exist?("config/workstation.toml.example")
  end

  test do
    assert_match "wot #{version}", shell_output("#{bin}/wot --version")
    assert_match "wot-git-shim", shell_output("#{bin}/wot-git-shim --version")
    schema_out = shell_output("#{bin}/wot schema")
    refute_empty schema_out.strip
  end
end
