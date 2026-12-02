# Shared body of the README hero recordings, MCP variant, sourced by
# mcp_hero_dark.tape and mcp_hero_light.tape (which set the output and the
# theme). Run from the repository root:
#   vhs assets/hero/mcp_hero_dark.tape && vhs assets/hero/mcp_hero_light.tape
# The demo runs a real MCP server and prints the real results; nothing here
# types them.

Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1200
Set Height 920
Set Padding 20
Set Margin 0
Set Framerate 20
Set TypingSpeed 0
Set CursorBlink false

# start the demo off screen; it clears the screen and shows its first step
Hide
Type "export PS1=''; clear"
Enter
Type ".venv/bin/python assets/hero/mcp_hero_demo.py"
Enter
Wait+Screen@20s /operator/
Show

# the steps (about 10 s), then the final frame held for about 3 s
Sleep 13s
