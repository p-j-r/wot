class Wot < Formula
  desc "Distributed, content-addressed, local-first version control CLI"
  homepage "https://github.com/p-j-r/wot"
  version "0.3.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "73724783d83562a4c5127855d666e62f8475062d3d4b916ada3805e7949018e1"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "5345981323088499775174a1dff0f114f5cab44f8851f06881d681924cf518a8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "6009d8c531c4f6622c742c58fea0aa500044af4b88b52413acd216e749ebfe19"
    end

    on_intel do
      url "https://github.com/p-j-r/wot/releases/download/v#{version}/wot-client-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "7a62d91d54102b87c29468317a9f35e08555e4db177a8f838d063201104e9255"
    end
  end

  def install
    bin.install "bin/wot"
    bin.install "bin/wot-git-shim"

    bash_completion.install "completions/wot.bash" => "wot" if File.exist?("completions/wot.bash")
    zsh_completion.install "completions/_wot" if File.exist?("completions/_wot")
    fish_completion.install "completions/wot.fish" if File.exist?("completions/wot.fish")
    (pkgshare/"completions").install "completions/wot.ps1" if File.exist?("completions/wot.ps1")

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
