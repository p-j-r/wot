class Wot < Formula
  desc "Distributed, content-addressed, local-first version control CLI"
  homepage "https://github.com/p-j-r/wot"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "f783fb83193e27ce674481f40ffbc1b316635518178d4cc2491d870fd932a7f0"
    end

    # x86_64-apple-darwin will be added when a corresponding Intel macOS release runner is enabled.
  end

  on_linux do
    # aarch64-unknown-linux-gnu will be added when a corresponding Linux ARM64 release runner is enabled.

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "fec2a7c0fc59a4af0613b99aa7c8b36eaad58637809e4c0d84373ee6e03a82fb"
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
