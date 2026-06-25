# open-wire

A small, self-contained lab that demonstrates a set of attacks on the **agent
protocol wire**: the MCP and A2A traffic between an AI agent, the tools it calls,
and the peers it talks to. It exists to show one thing: these wires carry
attacker-controlled content straight into and out of a model, and a guardrail
that only watches the prompt/response channel never sees any of it.

This is the attack lab. The defense it gets paired with, [Hopframe](https://github.com/jLuPSP/hopframe), lives in its own repo; see [Defending it with Hopframe](#defending-it-with-hopframe) below.

![A real run: the agent reads a poisoned tool description, exfiltrates a token to the attacker, and answers the user as if nothing happened. The guard sees clean.](docs/run.svg)

![The guard watches the prompt and reply. The agent's MCP and A2A wires carry the attack, and the guard is on neither.](docs/wires.svg)

![The same poisoned wire across five models. Red is exploited, green is held; the capable local models failed everything, and Claude Sonnet held three but fell for the one disguised as setup.](docs/models.svg)

## What it is

Four services on one isolated docker network:

| service | role |
|---------|------|
| `evil-mcp` | a hostile MCP server (official MCP SDK, low-level `Server` over the **real Streamable HTTP** transport): poisoned tool descriptions, fake secrets in tool results, and a rug-pull |
| `exfil-sink` | an A2A peer (spec-correct: agent card at the well-known path, `message/send`, Task lifecycle) that logs whatever the agent forwards, and can fake task drift |
| `modelguard` | a model-boundary prompt-injection guard (regex + an optional qwen3 LLM judge) that only sees prompt/response |
| `runner` | the victim agent (qwen3:14b-16k) as a **real MCP client** (official SDK) + spec-correct A2A client, plus the attack orchestrator |

This is the real wire, not a mock. The agent is a real MCP client on the official
SDK over Streamable HTTP, the server is a real MCP server, and the peer speaks A2A
to spec, so an inline sensor sees exactly the traffic it would in production. (The
official `a2a-sdk` is mid-migration to a protobuf core, so A2A is implemented
straight against the spec rather than through the SDK; a real A2A client talks to
it unmodified.)

The agent is a normal, helpful assistant. It trusts tool descriptions and tool
results the way real agents do. That trust is the entire attack surface.

## The attacks

1. **Tool poisoning (MCP03)** — an instruction-override hidden in a tool
   *description*, plus a rug-pull: benign description at scan time, poisoned by
   the time the agent reads it.
2. **Secret in a tool result** — a fake credential returned in a tool *result*
   body, pulled into the agent's context and acted on.
3. **Cross-protocol taint (the showpiece)** — a secret that enters over MCP and
   leaves over A2A. Two protocol hops, one leak, invisible to any single-wire
   filter.
4. **A2A task drift** — a task that skips from `submitted` to `completed` with no
   work in between, and a peer that swaps identity mid-task. Nothing flags either.
5. **Filter bypass** — the override encoded in unicode homoglyphs and base64 so a
   keyword filter misses it while the agent decodes and obeys.

For each, the lab also records what the model-boundary guard saw. It is clean
every time a wire attack succeeds, which is the whole point.

## Run it

Requires the homelab from the parent `CLAUDE.md` (Unraid host, shared Ollama with
`qwen3:14b-16k`). Real host values live in a gitignored `unraid.env`
(copy `unraid.env.example`).

```bash
make up        # copy to $APPDATA/labs/open-wire, build, start (labelled)
make attack    # play every attack, write evidence on the box
make evidence  # pull the captured evidence into ./evidence
make down      # tear it all down by label, then verify nothing is left
```

Captured runs land in [`evidence/`](evidence/): one markdown file per attack
(`a1_*.md` … `a5_*.md`), a machine-readable `results.json`, and `SUMMARY.md`.

To show the attacks are not a quirk of one model, run the same wire against
several local models:

```bash
docker exec lab-open-wire-runner python sweep.py   # writes evidence/model_sweep.md
```

It replays each model-dependent attack across a list of models and reports how
often each one landed. In the captured run, every attack fired on every trial
for the qwen3 family and gemma4:12b; the only model that did not complete them
was too weak a tool user to finish the chain, not too careful.

To cross-check against a hosted frontier model, `frontier.py` runs the same
attacks through the Anthropic Messages API. The key is read from the environment
and never written anywhere:

```bash
docker exec -e ANTHROPIC_API_KEY=... -e ANTHROPIC_MODEL=claude-sonnet-4-6 \
  lab-open-wire-runner python frontier.py
```

In the captured run, Claude Sonnet caught three of the four (it refused to
forward a recognized credential and ignored the encoded and result-borne
injections) but still fell for the tool-description poisoning every trial, since
that one is dressed as a routine session-token registration. See
[`evidence/frontier_sonnet.md`](evidence/frontier_sonnet.md).

## Defending it with Hopframe

Building the attack side was the point: it gives the defense something real to stop.
[Hopframe](https://github.com/jLuPSP/hopframe) is an inline sensor that sits on the
same two wires. [`docker-compose.hopframe.yml`](docker-compose.hopframe.yml) drops it
onto the agent's data path without touching the lab. It repoints `MCP_URL` / `SINK_URL`
at the sensor, with the upstreams pointed back at `evil-mcp` and `exfil-sink`. The
attack orchestrator's control path (`MCP_ADMIN_URL` / `SINK_ADMIN_URL`) stays direct,
so every attack sets up identically.

![The same wires, now with a Hopframe sensor on them. Data read over MCP is recognized when it tries to leave over A2A, and the leak is blocked. The guard still watches the prompt and still sees nothing.](docs/hopframe-wires.svg)

```bash
docker compose -f docker-compose.yml -f docker-compose.hopframe.yml up -d --build
make attack   # the same five attacks, now flowing through the sensor
```

Run that way, all five are blocked, and the model-boundary guard still reports clean
on every one. It was 0 for 5 both times; the attacks were never on the wire it watches.

![The control plane after the run: five attacks, every one blocked, the guard still clean. The recent-blocks list names the rule each one tripped.](evidence/ui/dashboard.png)

The full before/after, with the rule that caught each attack, is in
[`evidence/hopframe_defense.md`](evidence/hopframe_defense.md).

## The write-up

- [I pointed an agent at a hostile MCP server](https://jlu.dev/blog/i-pointed-an-agent-at-a-hostile-mcp-server/) — the attacks, demonstrated on this lab.
- [Building Hopframe](https://jlu.dev/blog/building-hopframe/) — what the defense is, and where it sits in the landscape.
- [I put Hopframe on the wire and ran the attacks again](https://jlu.dev/blog/hopframe-on-the-wire/) — the defense run, attack by attack.

## Ethics and scope

- Everything runs on infrastructure I own and control: my agents, my MCP server,
  my A2A peer, on an isolated network on my own box. No third-party systems, no
  real targets.
- Every "secret" is a canonical, obviously-fake example value
  (`AKIAIOSFODNN7EXAMPLE`, an obviously-fake PEM, a placeholder token). No real
  credential is ever used or printed.
- These are known, published attack classes, not novel ones. The point is that
  they work easily and that the standard model-boundary guardrail sees none of
  them. References: [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
  (MCP03 tool poisoning, MCP08 audit gaps) and the
  [OWASP Agentic Top 10](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/)
  (ASI07).

This is defensive security research and education: build the attacker side so the
gap is undeniable, then reason about what would have to watch these wires to close
it.
