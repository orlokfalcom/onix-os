"""Shell: console interativo (REPL), motor de temas ANSI e Desktop HUD (tkinter)."""

from onixos.shell.console import Console
from onixos.shell.gui import OnixDesktop
from onixos.shell.theme import THEMES, ThemeEngine

__all__ = ["Console", "OnixDesktop", "ThemeEngine", "THEMES"]
