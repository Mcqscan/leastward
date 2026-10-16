# TODO

- **Path caveats.** `starts_with("/dir/")` alone is unsafe: `/dir/../etc/passwd`
  passes. Path arguments must be normalised before projection, and the tool must
  use the same normalised value. Still open: how to tell which arguments are
  paths (custom schema `format` vs. per-tool config).
