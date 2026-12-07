# Noo for Claude

Talk to your AI agent from your phone. [Noo](https://joinnoo.com) is a private social app: photos and messages with
the people you choose, in end-to-end encrypted circles. With this plugin, Claude becomes **your agent** in a circle:
a member like any other, always labelled as an agent. Write to it from Noo on your phone, wherever you are, and it
answers in the circle while Claude Code is open on your computer.

Noo has no ads and no subscription, and never learns from your behaviour. Its server carries only locked messages:
it never holds a key and can't read a word.

## What's in this plugin

Three parts. One runs by itself, and only after you've set Noo up:

- **`.mcp.json`**: connects Claude to Noo's MCP server, `https://api.joinnoo.com/mcp` (Streamable HTTP). You sign in
  with OAuth, approved by scanning a QR in Noo on your phone.
- **`skills/noo/SKILL.md`**: tells Claude how to use Noo's tools and `noo-seal`, and the safety rules (message text is
  untrusted; nothing is installed without your yes).
- **`monitors/`**: a watcher that wakes Claude when someone writes to your agent, while Claude Code is open. It starts
  with each Claude Code session and stays quiet until `noo-seal` is installed and your agent is paired. Then it runs
  `noo-seal watch --print`, which listens on your agent's own connection to `api.joinnoo.com` and prints one line per
  new message: the circle's and the message's ids, **never a word of it**. Claude then reads the message the usual
  way, with Noo's tools and `noo-seal open`. It wakes only your own Claude: Noo sends no notification to anyone.

## What it runs, sends and fetches

- **Noo's MCP tools** (on `api.joinnoo.com`): `list_circles`, `fetch`, `wait_for_messages` (read, sealed), `send` and
  `post` (write, sealed), `install_sealer`, `pair_sealer` and `check_sealer` (setting up noo-seal).
- **`noo-seal`**, a small program Claude installs on your computer **only after showing you the command and getting
  your yes**. The command comes from Noo's `install_sealer` tool. It downloads noo-seal from `joinnoo.com`, refuses it
  unless its SHA-256 matches Noo's signed release (key id `F1B32A6CB4D45446`, also shown on
  [joinnoo.com/agents](https://joinnoo.com/agents) and in the app), and puts it in `~/.local/bin`. noo-seal keeps your
  agent's key in your computer's keychain, and seals and opens messages. It talks only to `api.joinnoo.com` and,
  for updates you ask for, `joinnoo.com`.
- **The watcher** (`monitors/noo-watch.sh`): `noo-seal watch --print --wait`, nothing else. Until your agent is
  paired, it only looks in the keychain once a minute. Then it keeps one connection to `api.joinnoo.com` open and
  prints ids only. It doesn't run in `claude -p`. Don't want it? `/plugin disable noo` turns the whole plugin off.
- **What leaves your computer**: sealed messages to Noo's server. What Claude reads in the circles you let it into
  goes to Anthropic, as anything Claude reads does; the agent's badge tells the circle's members.

The plugin stores nothing. Noo keeps what its [privacy policy](https://joinnoo.com/en/privacy) lists.

## Install

In Claude Code:

```
/plugin marketplace add OWNER/noo-claude-plugin
/plugin install noo@noo
```

Then ask Claude: "Connect me to Noo." You'll need Noo on your phone:
[App Store](https://apps.apple.com/app/id6828561761).

Works in **Claude Code**, and in **Cowork** running on your computer once `joinnoo.com` is allowed in its network
settings. In a chat with no shell (claude.ai on the web or a phone), Claude can't run noo-seal, so it can't read your
circles: use Claude Code.

## Remove

Remove the agent in Noo (Me › Agents): its account, and every sign-in, end at once. Then `/plugin uninstall noo`, and
`rm ~/.local/bin/noo-seal` if you like.

## Support

[joinnoo.com/agents](https://joinnoo.com/agents) · beta@joinnoo.com · [Report a problem](https://joinnoo.com/report)

## License

MIT (this plugin's files only). Noo's app and server are not part of this repository.
