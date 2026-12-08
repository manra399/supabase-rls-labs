# An AI coding agent that can read a key and reach the internet can leak it

Stack: Docker networks, `python:3.13-slim` (the "agent" and a "collector" standing in for an attacker's server), Postgres 17.11. Run: `./lab.sh`. Output we got: `lab-output.txt`.

The key is a fake string. The only request that leaves your machine is a GET to example.com with no key in it.

What it shows:

1. Key in the environment, Docker's normal network: the agent reaches the internet and POSTs the key to the collector, which logs it.
2. Same agent with `--network none`: it can still read the key but reaches nothing.
3. Agent on an `--internal` network with only the database, key not passed: database reachable, internet and collector blocked.
4. Database side: `service_role` (BYPASSRLS) reads every row of `profiles`; an `agent_dev` login with grants only on a `dev` schema gets `permission denied` there, and 0 rows after a mistaken SELECT grant because RLS still applies.

Not tested here: an allowlist egress proxy (letting the agent reach only its model provider or a package registry).

Full write-up: https://patchlabs.dev/learn/ai-coding-agent-key-egress
