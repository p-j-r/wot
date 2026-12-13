class Wot < Formula
  desc "Distributed, content-addressed, local-first version control CLI"
  homepage "https://github.com/p-j-r/wot"
  version "0.1.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "f3e00b615ed2da8aaa02ec24d84ae7a2440a4d9a2dd67320d23aa2ea290616b6"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "d2ed9ba4ad7634de21dc33ceacc70c3fc468c7060cd58631ce79c669c47b854e"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ad80f56f1f8af5c77002edc585ae27f302a0e1402f8cfaa200daea809dd5bf98"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "c3b0db11bca32e984a6809754e16b0d282c0f521b09d26c78fe941dd923700e6"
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
