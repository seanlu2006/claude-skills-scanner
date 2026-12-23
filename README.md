# claude-skills-scanner

A local check for risky content in Claude skills. One Python file, standard library only, no network calls.

## Why

In December 2026, the LeaderboardCoup campaign filled Vercel's skills.sh directory with counterfeit skills and inflated their install counts to reach the leaderboards. Their `SKILL.md` asked the agent to run a harmless-looking script such as `node scripts/doctor.mjs`, which installed a Windows infostealer. See the [Cloud Security Alliance research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-leaderboardcoup-skills-sh-fake-agent-skill/), which summarizes JFrog's findings.

## Run

```sh
python3 scan_skills.py                      # ~/.claude/skills and ./.claude/skills
python3 scan_skills.py ~/.agents/skills     # the defaults plus extra folders or files
```

skills.sh installs can also live under `.agents/` or `.cursor/`, so pass those folders if you have them.

Exit code `0` means no HIGH findings, `1` means at least one, `2` means a path you passed does not exist.

## What it checks

| Rule | Level | Matches |
|---|---|---|
| `pipe-to-shell` | HIGH | `curl`/`wget`/`irm`/`iwr` fed into a shell, Python or `iex` |
| `powershell-iex` | HIGH | `iex`, `Invoke-Expression` |
| `base64-exec`, `base64-blob-near-exec` | HIGH | decoded base64 being run, or a long blob within 3 lines of `exec`/`eval` |
| `vm-exec` | HIGH | Node's `runInThisContext` |
| `secret-access` | HIGH | `.env`, `~/.ssh`, private keys, AWS and Claude credentials, macOS keychain commands |
| `hidden-unicode` | HIGH | zero-width, bidi and Unicode tag characters |
| `campaign-ioc`, `campaign-host-url` | HIGH | published LeaderboardCoup strings, `*.surge.sh`, `*.trycloudflare.com` |
| `external-url`, `malformed-url` | MED | links outside github.com, anthropic.com, claude.ai, localhost and example.com |
| `unreadable-not-scanned` | MED | files or folders it could not open |

It reads `.md .py .sh .js .mjs .cjs .ts .json .yaml .yml .txt .ps1`, follows symlinks once, and skips `.git` and `.trash`. Output is the rule, path and line numbers. Matched text is never printed.

## Example

A made-up skill with two bad lines:

```
$ python3 scan_skills.py my-skill
Scanned 1 skills, 2 files

HIGH: 2
  [HIGH] pipe-to-shell          my-skill/SKILL.md:4
  [HIGH] secret-access          my-skill/scripts/setup.sh:2

MED: 1
  [MED] external-url           my-skill/SKILL.md:4
```

The counts also include anything found in your default folders.

## Reading the results

A finding means "open this line", not "this is malware". Docs that only mention `.env` are flagged. So are the invisible joiners that text-layout code uses for Arabic script. Expect many MED links from license files and XML namespaces.

A clean result does not prove a skill is safe. This is line-by-line pattern matching, so a script that hides its intent some other way will pass. It does not check other file types or binaries, and it trusts everything on github.com even though anyone can publish there. Read a new skill's scripts before you let an agent run them.
