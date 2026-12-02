# Shared body of the README hero recordings, sourced by hero_dark.tape and
# hero_light.tape (which set the output and the theme). Run from the
# repository root: vhs assets/hero/hero_dark.tape && vhs assets/hero/hero_light.tape
# The demo prints the real results of the snippet; nothing here types them.

Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1200
Set Height 480
Set Padding 20
Set Margin 0
Set Framerate 20
Set TypingSpeed 0
Set CursorBlink false

# start the demo off screen; it clears the screen and shows its first lines
Hide
Type "export PS1=''; clear"
Enter
Type ".venv/bin/python assets/hero/hero_demo.py"
Enter
Wait+Screen@20s /TrustedIssuer/
Show

# the steps (about 8.7 s), then the final frame held for 3 s
Sleep 12s
