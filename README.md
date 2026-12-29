# cage

Zero-Docker native OS sandbox for coding agents and MCP servers (Landlock, Seatbelt, Windows Job Objects/AppContainer).

`cage` wraps autonomous coding agents (Claude Code, Codex, OpenCode) and untrusted `npx`/`uvx` MCP servers in sub-10ms native OS isolation with default-deny credential protection and clean `stderr` violation reporting.

> Status: MVP under active development on `develop`. See [`SPEC.md`](./SPEC.md) for the architecture specification.

## License

MIT — see [LICENSE](./LICENSE).
