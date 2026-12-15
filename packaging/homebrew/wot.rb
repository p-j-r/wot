class Wot < Formula
  desc "Distributed, content-addressed, local-first version control CLI"
  homepage "https://github.com/p-j-r/wot"
  version "0.2.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "fe1c9bf061476627f33971bea3f056f11ed340667cce5df4cda5dcd7dd01058a"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "c3457c6ed2895015d62a5b690d33513fd8cf376505839e854d920af079e7ba60"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "05591cf6c88c0d8ebb428a7c635719be0a0181d07a6f8c27f4f40ce67ca1813c"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "e849c9edf2e4ce3b785215aa41c552164d2bc0e2440eb9edc7aa74747339c3b3"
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
