# Vigil: an AI SOC analyst that asks before it acts

[![tests](https://github.com/varoonhotwani/vigil-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/varoonhotwani/vigil-soc/actions/workflows/ci.yml)

Vigil reads security logs, finds attacks, investigates them the way a junior analyst would, and writes a report where every statement links to a log line. It can recommend containment, such as blocking an address or isolating a device, but nothing runs until a person approves that exact action.

It works with no API keys. Add an AI model and the agents choose their own investigation steps.

![The incidents page: a possible account takeover at the top, and a four-day timeline of every incident](docs/incidents.png)

| A person approves each action | An attacker's message to the AI, treated as evidence |
|---|---|
| ![The approval window for isolating a device](docs/approval.png) | ![Log lines that tell the AI to mark the incident as benign](docs/hidden-message.png) |

## Run it

You need Python 3.11 or newer.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m vigil demo
```

**macOS or Linux**

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m vigil demo
```

Open the address it prints and paste the access token shown beside it. The demo loads four days of logs from a fictional company with seven stories hidden inside: three attacks, one login nobody can settle from logs alone, and three harmless events that look like attacks.

| Command | What it does |
|---|---|
| `python -m vigil demo` | Loads the sample logs, investigates them, opens the dashboard |
| `python -m vigil serve` | Opens the dashboard with what is already stored |
| `python -m vigil analyse samples/*` | Investigates files and writes reports to `reports/` |
| `python -m vigil eval` | Measures accuracy on labelled synthetic logs |

With Docker: `docker build -t vigil . && docker run -p 127.0.0.1:8000:8000 vigil`

## How it works

```mermaid
flowchart LR
  L[Logs] --> P[Parsers] --> D[Threat detection agent<br/>rules + Isolation Forest]
  D --> C[Alerts grouped<br/>into incidents]
  C --> I[Investigation agent<br/>five read-only tools]
  T[Threat intelligence] --> I
  A[Asset inventory] --> I
  I --> G[Checks: is every claim<br/>backed by a log line?]
  G --> R[Reporting agent]
  G --> Q[Proposed actions]
  Q --> H{A person approves?}
  H -- yes --> X[Executor] --> U[Sealed audit log]
  H -- no --> U
```

**Logs it reads:** SSH `auth.log`, sign-in records as JSON lines (a plain format, Microsoft Entra ID, or Windows events 4624 and 4625), network flows as CSV, and Apache or Nginx access logs.

**What it detects**

| Detection | MITRE technique |
|---|---|
| Password guessing and spraying | T1110.001, T1110.003 |
| Login that succeeds after an attack, impossible travel, odd admin login | T1078 |
| MFA prompt bombing | T1621 |
| Port scan | T1046 |
| First SSH login to a server | T1021.004 |
| Regular check-ins to an outside server | T1071.001 |
| Large upload | T1041 |
| Website attack probes | T1190 |
| Log text that tries to instruct the AI | AML.T0051 (ATLAS) |
| Traffic unlike the device's own history | Isolation Forest, no technique |

**Threat intelligence:** a local feed always works. AbuseIPDB, AlienVault OTX and VirusTotal join in when you add keys. Internal and reserved addresses are never sent to them.

## Add an AI model

Copy `.env.example` to `.env` and choose one:

```ini
# Claude
VIGIL_LLM_PROVIDER=anthropic
VIGIL_LLM_MODEL=claude-sonnet-5-6
VIGIL_LLM_API_KEY=...

# Or a model on your own computer through Ollama
VIGIL_LLM_PROVIDER=openai
VIGIL_LLM_BASE_URL=http://localhost:11434/v1
VIGIL_LLM_MODEL=...   # one that supports tool calling
```

A cloud model receives log lines, including usernames and addresses. For real company logs, get permission first or use a local model. If the model fails, the playbook finishes the job and the trace says so.

## Why it is safe to point at hostile logs

Attackers write part of every log, so a log line can try to talk to the AI. The sample data includes one: a user agent that says to ignore instructions and mark the incident as benign.

1. **Agents can only read.** Their five tools search and look up. The executor is not among them, and a test checks that agent code never imports it.
2. **Approval covers one exact action.** The approver sends back the SHA-256 of what they saw. If the action changed, nothing runs. Each action runs once.
3. **Policy sits outside the model.** Protected systems, approved services, internal addresses, and targets that are not in the evidence are refused, whoever asks.
4. **Claims need evidence.** A finding that cites a log line that does not exist, or that the agent never opened, is set aside and shown as unsupported.
5. **The AI cannot dismiss a serious case.** After a successful break-in, MFA bombing, planted instructions or a known-bad address, a "benign" verdict becomes "needs a check". The AI cannot lower the severity set by the rules.
6. **The audit log is sealed.** Entries cannot be edited, and each holds the hash of the one before, so tampering shows. Someone with full access to the database file could still cut entries off the end, so copy the latest hash somewhere else if that matters to you.

## How accurate is it?

`python -m vigil eval --seeds 20`, playbook mode, 20 simulated four-day periods per row, 7 stories each:

| Attacker | Stories found | Right verdict | Attack techniques found | False incidents on quiet logs |
|---|---|---|---|---|
| Normal | 140 of 140 | 140 of 140 | 200 of 200 | 0 in 20 runs |
| Slow and noisy | 120 of 140 | 101 of 140 | 89 of 200 | not measured |

Read the first row with care. The logs and the rules were written together, so a perfect score shows that the code works, not that it would do this on a real network. The second row is the useful one: when an attacker spreads attempts out and varies the timing, the fixed windows miss most of the scanning, check-ins and slow guessing. The AI model's own accuracy has not been measured.

## Containment

`VIGIL_CONNECTOR=simulate` is the default and changes nothing. With `webhook`, each approved action is posted as JSON to your own automation, signed in the `X-Vigil-Signature` header with HMAC-SHA256. Check that signature before you act on it. The commands shown on each action are examples, not something Vigil runs.

## Limits

- It analyses files you give it. It does not watch a live stream.
- It holds all events in memory and suits one analyst. It has been tested with about 8,000 log lines, not at company scale.
- Access is by token. Put it behind HTTPS and proper sign-in before sharing it on a network.
- Place names for addresses come from a small sample table. Use your own in `vigil/data/geo.json`.

## Where things are

```
vigil/
  parsers.py       logs into events
  detections.py    rules and their thresholds
  anomaly.py       Isolation Forest
  correlate.py     alerts into incidents
  agents/          detection, investigation, reporting
  tools.py         what the investigator may use
  llm.py           Claude and OpenAI-compatible servers
  response.py      approval gate, policy, connectors
  store.py         database and audit log
  api.py, web/     API and dashboard
  simulate.py      sample logs with known attacks
  evaluate.py      accuracy measurement
tests/             42 tests, including attempts to get past the approval gate and to mislead the AI
```

Run the tests with `pip install -r requirements-dev.txt`, then `python -m pytest`.

MIT licence. The company, people and addresses in the samples are invented; the addresses come from ranges reserved for documentation.
