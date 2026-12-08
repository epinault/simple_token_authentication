defmodule SimpleTokenAuthentication.HexCooldownTest do
  use ExUnit.Case, async: true

  test "mix.exs sets a 7-day Hex dependency cooldown" do
    assert Mix.Project.config()[:hex][:cooldown] == "7d"
  end
end
