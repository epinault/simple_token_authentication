defmodule SimpleTokenAuthentication.Mixfile do
  use Mix.Project

  @source_url "https://github.com/epinault/simple_token_authentication"
  @version "1.1.0"

  def project do
    [
      app: :simple_token_authentication,
      version: @version,
      elixir: "~> 1.14",
      description: "A plug that checks for presence of a simple token for authentication",
      build_embedded: Mix.env() == :prod,
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      hex: hex(),
      dialyzer: [
        plt_add_apps: [:mix]
      ],
      docs: docs(),
      package: package(),
      test_coverage: [summary: [threshold: 90]],
      aliases: aliases()
    ]
  end

  def cli do
    [preferred_envs: [precommit: :test]]
  end

  def application do
    [extra_applications: [:logger, :plug]]
  end

  defp deps do
    [
      {:credo, "~> 1.6", only: [:dev, :test]},
      {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: :dev, runtime: false},
      {:ex_doc, "~> 0.28", only: :dev, runtime: false},
      {:plug, ">= 1.3.0"},
      {:telemetry, "~> 0.4 or ~> 1.0"}
    ]
  end

  # Ignore Hex releases younger than 7 days when resolving dependencies
  # (supply-chain hardening, needs Hex >= 2.6.0). Escape hatch for urgent
  # fixes: HEX_COOLDOWN=0d mix deps.update <pkg>
  defp hex do
    [cooldown: "7d"]
  end

  defp aliases do
    [
      precommit: [
        "format --check-formatted",
        "deps.unlock --check-unused",
        "compile --warnings-as-errors",
        "test --warnings-as-errors --cover",
        "credo --strict"
      ]
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: [
        {:"README.md", title: "Readme"},
        "CHANGELOG.md",
        {:"LICENSE.md", title: "License"}
      ],
      source_url: @source_url,
      source_ref: "v#{@version}",
      homepage_url: @source_url
    ]
  end

  defp package do
    [
      name: :simple_token_authentication,
      files: ["lib", "mix.exs", "README*"],
      licenses: ["MIT"],
      links: %{
        "GitHub" => "https://github.com/epinault/simple_token_authentication",
        "Docs" => "https://hexdocs.pm/simple_token_authentication/#{@version}/",
        "Changelog" => "#{@source_url}/blob/master/CHANGELOG.md"
      }
    ]
  end
end
