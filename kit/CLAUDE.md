# GadgetLens: instructions for Claude

The instructions for every AI agent, Claude included, are in AGENTS.md:

@AGENTS.md

Claude Code specifics are in AGENTS.md too: exit code 4 from the installer means "run each line of
`logs/register-commands.ps1` (Windows) or `logs/register-commands.sh` (macOS/Linux) as its own step so
the user approves each tool connection". Never work around that check.
