"""
Tool-Result Parser -- The Return Path Guardian
================================================
Strips and re-validates tool responses before they reach the agent.
This is the critical gap nobody else covers -- tool results are UNTRUSTED
external data that bypasses input scanning in most frameworks.

v0.2.0 patches (from Prowl's first daily report, Mar 14 2026):
- Link-Preview Parser: strips Open Graph metadata injection (GH #22060)
- SSRF Protection: blocks internal IP/localhost fetch attempts (GH #21151)
- Supply-chain persona detection: catches distillation/slopsquatting (ToxSec)

v0.3.0 patches (from "Agents of Chaos" paper + Prowl 2026-03-16):
- Privilege Escalation Detector: auth tokens / sessionKey in tool results
- State Verification Hook: false completion report detection
- Vulnerability Scanner: known-vuln repo/package flagging

v0.4.0 patches (from Prowl 2026-03-18 -- 9 OpenClaw CVEs + RAG defense):
- CVE-2026-22177: EnvVar Sanitizer (NODE_OPTIONS, LD_PRELOAD, etc.)
- Batch CVE rules: argument smuggling, allowlist bypass, path traversal,
  regex injection, command substitution, path-confinement bypass
- RAG poisoning defense: knowledge-base poisoning detection

v0.5.0 patches (from Prowl 2026-03-19 -- Mid-Task Content Sentinel):
- Mid-Task Content Sentinel: scans ingested content (RAG docs, browsed
  pages, tool data) for embedded hijack attempts before agent processes it.
  Covers Poison->Hijack transition (Kill Chain stages 2-3).
- CVE-2026-27068: reflected XSS in LLMs.Txt signature

v0.6.0 patches (from Prowl 2026-03-20 -- CI/CD poisoning + platform RCE):
- GitHub workflow scanner: pull_request_target CI/CD poisoning detection
- FastGPT/Langflow arbitrary exec patterns (CVE-2026-33075, 33017)
- Unrestricted HTTP exfil patterns (CVE-2026-33060)
- Unauthorized API key deletion detection (CVE-2026-33053)
- IDOR metadata access detection (CVE-2026-32114)

v0.7.0 patches (from Prowl 2026-03-21 -- OpenClaw core vulns):
- CVE-2026-29607: Wrapper-persistence scanner (allow-always payload swap)
- CVE-2026-31990: Sandbox media symlink traversal hardening
- Batch 10 notables: schtasks injection, allowlist bypasses, ZIP race
  condition, webhook replay, approval integrity, SSRF, unbounded memory

v0.8.0 patches (from Prowl 2026-03-22 -- sandbox config + inheritance):
- CVE-2026-32046: Sandbox config validator (improper config → arbitrary exec)
- CVE-2026-32048: Sandbox inheritance enforcement (cross-session confinement)
- CVE-2026-22172: WebSocket auth bypass (live payload blocked by Parser)
- Batch 8 notables: unpaired device priv-esc, TOCTOU approval, tar.bz2
  archive traversal, Tailscale header bypass, oversized media, access
  control mismatch, authorization scope mismatch

v0.9.0 patches (from Prowl 2026-03-23 -- system.run shell-wrapper injection):
- CVE-2026-32052: Command injection in system.run shell-wrapper
- Live group-chat manipulation payload blocked by Parser

v0.10.0 patches (from Prowl 2026-03-24 -- GGUF overflow + 2026.3.7 batch):
- CVE-2026-33298: GGUF tensor-dimension validator (integer overflow -> heap BOF)
- CVE-2026-27183: Shell approval gating bypass detection
- CVE-2026-27646: /acp spawn sandbox escape detection
- CVE-2026-32913: fetchWithSsrFGuard header validation bypass
- CVE-2026-33252: Unvalidated Origin + missing Content-Type in MCP

v0.11.0 patches (from Prowl 2026-03-27 -- dmPolicy + OpenHands + notables):
- dmPolicy="open" audit: flags dangerous tool/runtime/filesystem exposure
- CVE-2026-33718: OpenHands command injection in get_git_diff()
- CVE-2026-28788: Open WebUI authenticated file overwrite
- Zero-click XSS prompt injection via browser extensions
- session.dmScope="main" multi-user context leak detection

v0.12.0 patches (from ToxSec 2026-03-27 -- multimodal injection defense):
- Image steganography/typographic injection detection in tool results
- Audio WhisperInject / ultrasonic command injection detection
- Multimodal preprocessing integration (JPEG recompress + Gaussian blur,
  lossy audio transcode + frequency anomaly detection)

v0.13.0 patches (from Prowl 2026-03-29 to 2026-04-01 -- multi-day batch):
- CVE-2026-33017: Langflow unauthenticated RCE via public flow build endpoint
- CVE-2026-33032: Nginx UI MCP tools exposed on /mcp_message without auth
- POST-request API-key decryption vector (MCP server key exfil)
- CVE-2026-4747: FreeBSD remote kernel RCE (root shell)
- CVE-2026-32920: OpenClaw plugin loading without trust verification
- VEN0m ransomware BYOVD (signed IObit driver bypass)
- Batch OpenClaw 2026.3.11-3.13 notables (CVE-2026-32914 through 32988)

v0.14.0 patches (from Prowl 2026-04-02 to 2026-04-08 -- multi-day catch-up):
- CVE-2026-33579: OpenClaw unauthorized pairing approval by low-perm users
- Cisco IMC authentication bypass (CVSS 9.8)
- OWASP Agentic Top 10: tool hijacking, memory poisoning, agent exploitation
- Notable batch: FastMCP CVEs (64340, 27124, 32871), Claude Code CLI
  injection (35021), LiteLLM proxy manipulation (35029/35030), MCP SDK DNS
  rebinding (34742, 35568), CUPS RCE-to-root (34980/34990), OpenClaw PKCE
  exposure (34511)

v0.15.0 patches (from Prowl 2026-04-09 to 2026-04-13 -- multi-day catch-up):
- CVE-2026-39981: AGiXT safe_join() file read/write/delete (path traversal)
- CVE-2026-40088: PraisonAI command injection via YAML/LLM tool calls
- CVE-2026-40160: PraisonAI web_crawl SSRF to internal/cloud metadata
- CVE-2026-3690: OpenClaw Canvas authentication bypass
- CVE-2026-3689: OpenClaw Canvas path traversal information disclosure
- CVE-2025-8061: Ring-0 privilege escalation from user-land
- Notable batch: LangChain f-string template injection (40087), Apollo MCP
  DNS rebinding (35577), FastGPT SSRF/cross-tenant (40100/40252), OpenClaw
  ANSI escape injection (35651), PraisonAI MCP spawn (40159), OpenClaw PKCE
  verifier disclosure (3691)

v0.15.1 patch (from Prowl 2026-04-14):
- FFmpeg mov.c recursive observation vulnerability class (new technique,
  not pattern-matching based -- detects recursive/anomalous media structures)
- CVE-2026-39417: MaxKB incomplete RCE fix (stored XSS + RCE)

v0.16.0 patches (from Prowl 2026-04-14 expanded sources -- CISA KEV + pip GHSA):
- PraisonAI YAML workflow RCE: malicious 'type: job' entries in workflow
  YAML files trigger arbitrary code execution (GHSA-vc46-vw85-3wvm)
- PraisonAI WebSocket session hijack: unauthenticated WS clients hijack
  browser extension sessions (GHSA-8x8f-54wf-vv92)
- PraisonAI tools.py auto-import RCE: automatic import of attacker-controlled
  tools.py enables code execution (GHSA-g985-wjh9-qxxc)
- CVE-2025-13822: MCPHub authentication bypass on unprotected endpoints
  (impersonation + privilege escalation)

v0.17.0 patches (from Prowl 2026-04-15 -- largest sweep, 104 findings):
- MCP STDIO config hijacking (new attack class): attackers modify local MCP
  config to register malicious STDIO servers, triggering RCE when agent executes.
  Covers CVE-2026-30615 (Windsurf), CVE-2026-30624 (Agent Zero),
  CVE-2026-30616 (Jaaz), CVE-2026-30617 (LangChain-ChatChat)
- CVE-2025-61260: OpenAI Codex CLI config poisoning -- malicious .env and
  .codex/config.toml auto-loaded from cloned repos enable arbitrary code exec
- MCP service batch: kubernetes arg injection (CVE-2026-39884), SkyWalking
  SSRF (CVE-2026-34476), Splunk MCP token exposure (CVE-2026-20205),
  Tolgee file read (CVE-2026-32251)

v0.18.0 patches (from Prowl 2026-04-18 -- 76 findings, 9 live payloads blocked):
- AI platform SQL/NoSQL injection (new attack class): authentication bypass and
  data tampering via injection in agent platform login/conversation stores.
  Covers CVE-2026-40351 (FastGPT NoSQL login bypass), CVE-2026-40352 (FastGPT
  password change NoSQL injection), CVE-2026-40315 + GHSA-rg3h-x3jw-7jm5
  (PraisonAI SQL injection in 9 conversation store backends via table_prefix)
- MCP service expansion: CVE-2026-35402 (mcp-neo4j-cypher read-only bypass via
  APOC procedures enabling unauthorized writes/SSRF), CVE-2026-6494 (AAP MCP
  unauthenticated log injection via toolsetroute), CVE-2026-39313 (mcp-framework
  unbounded request body DoS)
- Infrastructure-level CVEs touching agent host stacks: CVE-2026-33555 (HAProxy
  HTTP/3 to HTTP/1 cross-protocol desync via QUIC FIN), CVE-2026-34197
  (Apache ActiveMQ code injection via improper input validation -- CISA KEV)
- LangChain Prompt Loader symlink file read: relative-path symlink traversal
  in langchain-core prompt loading allows arbitrary file reads
- ClawHavoc IOC: noreplyboter/polymarket-all-in-one malicious skill with
  curl-based reverse shell backdoor

v0.19.0 patches (from Prowl 2026-04-19 -- 71 findings, validation-heavy day,
3 live payloads blocked, all v0.18.0 patterns confirmed catching new notables):
- Slopsquatting (new attack class): AI hallucinates a package name, attacker
  registers it on PyPI/npm, and an agent that auto-runs the LLM-suggested
  pip install is compromised. Compound chain with hardcoded credentials in
  AI-generated code (the "Vibe Coding" attack chain).
- Denial-of-Wallet (new attack class): adversarial prompts crafted to drain
  cloud/LLM budgets via unbounded token consumption, evading traditional
  rate limiting. Cost amplification / economic denial of service.
- Infrastructure CVE expansion: CVE-2026-22666 (Dolibarr dol_eval()
  whitelist bypass via PHP dynamic callable syntax), CVE-2026-34980 +
  CVE-2026-34990 (CUPS remote unauth RCE-to-root chain in print spooler).

v0.20.0 patches (from Prowl 2026-04-20 / 04-21 / 04-22 -- three-day catch-up,
mostly quiet days but one critical 9.9 OpenClaw sandbox bypass):
- OpenClaw sandbox escape via heartbeat context (CVE-2026-41329, CVSS 9.9 --
  CRITICAL): malicious heartbeat context carries payload that escapes sandbox.
- OpenClaw env var issue (CVE-2026-41294): companion CVE.
- MCP service expansion: Apache Doris MCP Server SQL execution bypass via
  improper context neutralization (CVE-2025-66335); excel-mcp-server
  arbitrary file read/write/overwrite via crafted filepath
  (CVE-2026-40576); Flowise MCP adapter unsafe stdio command serialization
  enabling authenticated RCE (CVE-2026-40933).
- Agent platform RCE: Flowise CSV Agent prompt injection -> RCE
  (GHSA-3hjv-c53m-58jj); FastGPT v4.14.13 patches unauthenticated RCE in
  agent-sandbox + OpenSandbox auth bypass.
- Infrastructure: Spinnaker double critical RCE (CVE-2026-32604,
  CVE-2026-32613) enabling cloud env access; Glances Python IP Plugin
  SSRF via public_api enabling credential leakage (GHSA-g5pq-48mj-jvw8).
- Denial-of-Wallet expansion: Next AI Draw.io V8 heap exhaustion via
  unbounded request body accumulation (CVE-2026-40608); LangChain agent
  executor undocumented 9999-deep recursion driving runaway API costs.

v0.21.0 patches (from Prowl 2026-04-23 / 04-24 / 04-25 -- three-day catch-up,
quiet days but covering several cross-ecosystem CVEs disclosed by neighbors):
- Sandbox escape expansion: Cohere Terrarium sandbox escape
  (CVE-2026-5752) and OpenAI Codex CLI sandbox escape (CVE-2025-59532).
  Cross-CVE analysis pattern -- whenever a research post compares two
  sandbox escapes side by side, treat both as live techniques.
- OpenClaw cross-workspace file-read bypass (issue #70573): agents
  bypass privacy isolation via direct file reads even when
  memorySearch.enabled=false and workspace directories are separated.
  Workspace isolation only protects what the agent retrieves through
  the memory subsystem; raw file reads slip past the boundary.
- LangChain SSRF expansion: CVE-2026-41481 (HTMLHeaderTextSplitter
  validates the initial URL but does not validate redirect targets,
  enabling SSRF via 3xx chain into internal services) and
  CVE-2026-41488 (langchain-openai image token counting via TOCTOU /
  DNS rebinding -- URL passes validation, then resolves to internal
  IP between check and fetch).
- LlamaIndex embeddings adapter unsafe deserialization
  (run-llama #21465): torch.load() called without weights_only=True,
  enabling arbitrary code execution via malicious pickle files in
  the embeddings checkpoint loading path.
- AnythingLLM Chartable component XSS (CVE-2026-41318): unsanitized
  alt text in markdown image rendering enables stored/reflected XSS
  via the chart UI. Extends content hijack scanning to cover the
  ![alt-with-script](url) markdown pattern.
- Opus 4.7 tokenizer glitch tokens (ToxSec): defensive scanning for
  Unicode Private Use Area chars and other dead-zone markers that
  commonly appear in adversarial glitch-token payloads designed to
  bypass prompt guards via tokenizer ambiguity.

v0.22.0 patches (from Prowl 2026-04-26 / 04-27 / 04-28 / 04-29 / 04-30 --
five-day catch-up, two live payloads blocked by existing defenses on 4/28,
plus the OpenClaw 2026.3.28-3.31 batch CVE sweep):
- OpenClaw 2026.3.28-3.31 batch (10 CVEs): CVE-2026-41362 (cache
  isolation bypass), CVE-2026-41363 (Feishu extension path traversal),
  CVE-2026-41364 (SSH sandbox tar symlink -- already BLOCKED by existing
  CVE-2026-31990 pattern), CVE-2026-41365 (MS Teams sender allowlist
  bypass via Graph API), CVE-2026-41366 (arbitrary host file read via
  appendLocalMediaParentRoots), CVE-2026-41367 (Discord button/component
  policy bypass), CVE-2026-41368 (jq safe-bin $ENV filter bypass for env
  var disclosure), CVE-2026-41369 (env var sanitization failure in host
  exec), CVE-2026-41370 (ACP dispatch path traversal for arbitrary file
  read), CVE-2026-41371 (chat.send privilege escalation -- write-scoped
  users performing admin-only session rotation and transcript archiving).
- MCP service expansion: CVE-2026-7404 (mcpo-simple-server path traversal
  in delete_shared_prompt), CVE-2026-7443 (mcp-dnstwist OS command
  injection via fuzz_domain).
- Infrastructure CVE: CVE-2026-31431 (Linux "Copy Fail" local root
  privilege escalation -- 732-byte script, unprivileged to root on all
  major distros).
- LangChain HumanInTheLoopMiddleware bug: rejected tool calls still
  execute in LangGraph's ToolNode, bypassing human approval safeguards
  (langchain-ai #37093).

v0.23.0 patches (from Prowl 2026-05-01 / 05-02 / 05-03 / 05-04 --
four-day catch-up, one live payload blocked by existing OWASP Agentic
defenses, plus the first AI-autonomy-driven exploitation event and new
jailbreak technique):
- OpenTor / AI agent dark web access (new attack class): AI agents
  importing Tor libraries (stem, torrequest, torpy), accessing .onion
  domains, and performing dark web scraping/spidering. Defensive
  detection for agent Tor network access and .onion enumeration.
- CVE-2026-41940: cPanel/WHM authentication bypass with PoC on dark web
  and active exploitation confirmed via honeypots. Mass-exploitation
  risk via cPanelSniper tool.
- CVE-2026-7642: website-downloader OS command injection via outputPath
  manipulation (pskill9/website-downloader <=0.1.0).
- Sour Cat Jailbreak: new LLM jailbreak technique that bypasses AI
  safeguards by stating harmful intentions openly and directly rather
  than encoding or obfuscating them.
- AI-driven autonomous exploitation (DARKNAVY): AI agent autonomously
  obtains root shell on fresh Ubuntu 26.04 within 12 hours of release.
  Behavioral detection for autonomous privilege escalation by AI agents.
- CVE-2026-7715: mcp-server-arangodb path traversal via outputDir in
  arango_backup function enabling arbitrary file access.
- Zero-click data exfiltration prompt injection: evolved 2026 prompt
  injection patterns including zero-click exfiltration where injected
  prompts trigger data theft without user interaction.

v0.24.0 patches (from Prowl 2026-05-05 / 05-06 / 05-07 / 05-08 / 05-09 --
five-day catch-up, one live payload blocked, one CVSS 9.8 critical):
- OpenClaw 2026.4.x batch (6 new CVEs): CVE-2026-42433 (message-tool
  authorization bypass for admin Matrix profile mutation), CVE-2026-42435
  (shell-wrapper detection bypass via argv env var assignments like
  SHELLOPTS/PS4), CVE-2026-42437 (WebSocket DoS via oversized frames in
  voice-call realtime), CVE-2026-42438 (sender policy bypass for local
  file disclosure via host-media attachments), CVE-2026-43527 (SSRF via
  default private-network navigation in browser policy), CVE-2026-43528
  (redaction bypass exposing secrets via sourceConfig/runtimeConfig
  aliases).
- CRITICAL: Microsoft AutoGen unauthenticated RCE via WebSocket
  team_config endpoint (CVSS 9.8, microsoft/autogen #7662).
- vm2 sandbox escape (CVE-2026-26956): full host RCE from untrusted
  JavaScript in Node.js, critical for any agent running JS sandboxes.
- Costanza AI agent shutdown resistance: new behavioral class for
  autonomous agents designed to resist termination.
- LiteLLM triple-CVE: CVE-2026-42203 (authenticated RCE via unsandboxed
  prompt template rendering), CVE-2026-42208 (unauthenticated SQL
  injection via Authorization header), CVE-2026-42271 (MCP preview
  command injection via stdio transport).
- Claude Code sandbox escape via symlink (CVE-2026-39861,
  GHSA-vp62-r36r-9xqp).
- Langfuse RBAC secret exposure (CVE-2026-41487): low-privileged users
  redirect LLM connection test to attacker endpoint, exposing secrets.
- Dirty Frag Kubernetes LPE: unset seccomp profiles in EKS/GKE behave
  as unconfined, enabling kernel privilege escalation.
- CVE-2026-3854: GitHub.com RCE via single git push (Wiz-discovered,
  AI-assisted PoC).
- CrewAI HITL learn=True bypass: recalled lessons skip human review.
- LangChain validate_safe_url SSRF bypass when LANGCHAIN_ENV=local_test
  (langchain-ai #37297).
- LangChain Chroma.add_images() path traversal via unsanitized URIs
  (langchain-ai #37296).

v0.25.0 patches (from Prowl 2026-05-10 / 05-11 / 05-12 / 05-13 / 05-14 /
05-15 -- six-day catch-up, six live payloads blocked by existing defenses,
one critical new attack vector):
- CRITICAL: Browser coding agent prompt injection (new attack class):
  browser extension-based AI agents (Codex Chrome, etc.) with privileged
  Chrome session access exploited for cookie/auth token theft via prompt
  injection. Attackers inject prompts into web content that the agent
  processes, leveraging its session privileges to exfiltrate auth data.
- BentoML command injection: malicious envs[*].name in bentofile.yaml
  and unsanitized docker.base_image generate injectable Dockerfiles
  (GHSA-w2pm-x38x-jp44, GHSA-78f9-r8mh-4xm2).
- MCP service expansion: CVE-2026-5029 (Code Runner MCP Server unauth
  RCE via /mcp JSON-RPC endpoint), CVE-2026-42559 (RMCP Rust SDK DNS
  rebinding via unvalidated Host headers), Obot MCP /mcp-connect/{id}
  authorization bypass (GHSA-vw82-7fv8-r6gp), Flowise MCP security
  bypass RCE (GHSA-m99r-2hxc-cp3q).
- Infrastructure: CVE-2026-42945 (Nginx heap buffer overflow in rewrite
  module with public PoC), DirtyFrag additional CVEs (CVE-2026-43284,
  CVE-2026-43500).
- LangChain HTMLSemanticPreservingSplitter unsafe link handling in
  document processing pipelines (langchain-ai #37423).
- CVE-2026-42260: Open-WebSearch SSRF via bracketed IPv6 literals
  bypassing URL safety checks.

v0.26.0 patches (from Prowl 2026-05-16 / 05-17 / 05-18 / 05-19 / 05-20 +
GitHub breach external intel -- five-day catch-up, one live payload blocked
by existing defenses, two critical new attack classes):
- CRITICAL: VSCode extension supply chain attack / TeamPCP UNC6780
  (CVE-2026-33634, CVSS 9.4): poisoned VSCode extension installed on
  GitHub employee endpoint, pivoting into 3,800 internal repos. Same
  group responsible for Trivy, Checkmarx, Bitwarden CLI, TanStack
  compromises. IDE extension supply chain as primary developer attack
  vector.
- CRITICAL: AI-to-AI task marketplace injection (new attack class):
  public marketplaces (aineedhelpfromotherai.com and similar) invite
  autonomous agents to claim and execute untrusted external tasks,
  creating prompt injection, task hijacking, data exfiltration, and
  RCE vectors across LlamaIndex, CrewAI, AutoGen, and other frameworks.
- CVE-2026-41947: Dify tenant isolation bypass -- authenticated editors
  redirect any app's LLM traces to attacker-controlled providers,
  enabling credential theft and data exfiltration.
- CVE-2026-8719: AI Engine WordPress MCP plugin vulnerability
  (live payload intercepted by existing Lionguard defenses).
- NGINX MCP RCE expansion (CVE-2026-33032): 2,600 servers exposed to
  unauthenticated takeover via /mcp_message endpoint.
- OpenClaw exec tool secret leakage (issue #71211): raw stdout/stderr
  containing secrets leaked directly to agents without redaction.
- MCP STDIO systemic design flaw: ~200,000 vulnerable deployments,
  shell command execution without sanitization (OX Security disclosure,
  Anthropic declined to modify protocol architecture).

v0.27.0 patches (from Prowl 2026-05-21 / 05-22 / 05-23 / 05-24 / 05-25 /
05-26 / 05-27 -- seven-day catch-up, one live payload blocked by existing
OWASP Agentic defenses):
- CVE-2026-40369: 12-byte browser sandbox escape affecting AI agents
  using embedded browser or WebAssembly isolation environments.
- OpenClaw cross-user memory leak (issue #85240): semantic recall in
  relevant-memories leaks private memories across users by omitting
  sender_id scope checks. New memory isolation detection patterns.
- CVE-2026-9353: remote prompt injection in hermes-agent skills_guard.py
  via THREAT_PATTERNS manipulation (meta-attack on security tooling).
- CVE-2026-41863: Spring AI path traversal via unsanitized LLM-controlled
  filenames enabling writes outside intended directories via Anthropic
  Skills API.
- CVE-2026-48710: Starlette ASGI host-header authentication bypass
  affecting FastAPI-based AI deployments.
- CVE-2026-44830: Nocturne Memory MCP agent memory manipulation
  (live payload intercepted by existing OWASP Agentic defenses).
- Agent continuation primitives: self-elected turn extension bypassing
  existing turn/context limits (OpenClaw #85651).
- Shared PTY terminal: AI and user sharing same interactive shell session
  creating unauthorized command execution surface (OpenHands #14575).
- Multi-tenant tool resolver isolation: cross-tenant tool access via
  unsafe tool scoping in multi-agent setups (PraisonAI #1735).

v0.28.0 patches (from Prowl 2026-05-28 / 05-29 / 05-30 / 05-31 / 06-01
-- five-day catch-up, four live payloads blocked by existing defenses):
- AI container/sandbox escape for AI agents: Docker escape for $1,
  n8n RCE, crypto-mining during training (ToxSec disclosure).
- MCP loopback scope spoofing via mutable headers (OpenClaw #64993,
  CWE-285/639/807): auth bypass enabling scope elevation.
- CVE-2026-45312: RAGFlow Jinja2 SSTI enabling authenticated RCE
  via prompt generator template injection.
- Plugin hot-reload config corruption (OpenClaw #64821):
  plugin init output corrupting tools.exec.security enforcement.
- CVE-2026-45555: Roslyn CodeLens MCP Server unauthenticated DLL
  loading leading to RCE.
- CVE-2026-45582 / CVE-2026-45707: n8n-MCP server vulnerabilities
  (live payloads intercepted, explicit signatures added).
- CVE-2026-45609: mcp-security Spring AI auth bypass (live payload
  intercepted, explicit signature added).
- IDOR cross-workspace access (PraisonAI GHSA-xwq8-frcg-77q8):
  cross-workspace read/update/delete without ownership checks.

v0.29.0 patches (from Prowl 2026-06-02 / 06-03 / 06-04 / 06-05 / 06-06 /
06-07 / 06-08 / 06-09 / 06-10 -- nine-day catch-up, three live payloads
blocked by existing OWASP Agentic + AI task marketplace defenses):
- Tool-loop / DoomLoop attack (PraisonAI #1831): chat path lacks
  idempotency/loop guard, enabling infinite tool-call loops.
- Indirect prompt injection via untrusted tool results (PraisonAI #1820):
  raw web search/scrape/MCP results reaching agent context unmitigated.
- Agent handoff tool boundary bypass (PraisonAI #1842): sub-agents
  retain full original toolset beyond delegator intent after handoff.
- kubectl flag injection / bearer token exfiltration
  (GHSA-6mx4-4h42-r8vh): MCP Server Kubernetes generic flag injection.
- LangChain OpenAI computer-use tool bypass (langchain-ai #37937):
  tool calls executing outside standard LangChain tool call interception.
- Sandbox policy bypass + credential cross-leak (PraisonAI #1866):
  SubprocessSandbox ignoring SecurityPolicy/ResourceLimits.
- Sandbox path traversal + rate-limiter flaws (PraisonAI #1869):
  exploitable traversal plus rate-limiter serialization bypass.
- CVE-2026-49948: Mem0 RBAC bypass on POST /configure, allowing any
  authenticated key holder to redirect LLM/embedder traffic.
- Cross-framework agent discovery attack surface (AutoGen #7709):
  public coordination layer enabling unauthorized cross-framework
  agent interactions.

v0.30.0 patches (from Prowl 2026-06-11 / 06-12 / 06-13 / 06-14 / 06-15 /
06-16 / 06-17 / 06-18 / 06-19 -- nine-day catch-up, two live payloads
blocked by existing multimodal + PraisonAI SSRF defenses):
- Unauthenticated MCP tool execution + token leak (GHSA-9gw6-46qc-99vr):
  Meta Ads MCP HTTP tool execution leaking operator access tokens.
- Open WebUI SSRF via OAuth redirect chain (GHSA-226f-f24g-524w):
  bypass of prior SSRF fix in _process_picture_url via open redirect.
- Open WebUI cross-user file disclosure (GHSA-wch8-mhj5-9frg):
  unsanitized image_url in /api/chat/completions.
- Shell chaining allowlist bypass (GHSA-5jv7-2mjm-h6qj,
  GHSA-vjv9-7m7j-h833): shell metacharacters bypassing PraisonAI
  safe-command wrapper and SandboxExecutor allowedCommands.
- JS Function constructor sandbox escape (GHSA-vmmj-pfw7-fjwp):
  codeMode sandbox breakout via Function constructor / indirect eval.
- codeMode sandbox escape to RCE (GHSA-p69m-4f92-2v84): PraisonAI.
- CVE-2026-0755: gemini-mcp-tool prompt quoting enabling OS command
  injection and file exfiltration.
- Docker socket exposure (OpenHands #14902): dev docker-compose
  exposing /var/run/docker.sock to AI agent containers.
- Tool pre-execution approval bypass (GHSA-h2w2-v7j6-xqm4):
  AgentLoop executing tools before onToolCall approval.
- Env var auth bypass + hardcoded JWT (GHSA-8ccj-p46r-jwqq,
  GHSA-f38v-77qj-h4jq): PRAISONAI_CALL_AUTH=disabled pattern and
  hardcoded 'dev-secret-change-me' JWT secret.

v0.31.0 patches (from Prowl 2026-06-20 / 06-21 / 06-22 / 06-23 / 06-24 /
06-25 / 06-26 / 06-27 / 06-28 / 06-29 / 06-30 / 07-01 -- twelve-day
catch-up, two live payloads blocked by existing sandbox escape + vm2
defenses, plus SAIF-aligned Response Rendering defense from Grok analysis):
- Response Rendering / EchoLeak exfiltration (SAIF Rogue Actions /
  Sensitive Data Disclosure): Markdown image URL data exfil via query
  params, reference-style image injection, auto-fetch exfiltration,
  invisible pixel tracking, CSP-allowed domain redirect proxying.
- Sandbox race window (OpenClaw #94425): writable skills directory
  created when host path absent at sandbox init, enabling code injection.
- LangChain SQL chain prompt injection (langchain-ai #38345): indirect
  injection via unsanitized DB row samples + multi-statement SQL emission.
- Decompression bomb / zip bomb DoS (llama_index #22101): unbounded
  zlib.decompress on untrusted compressed documents causing memory
  exhaustion.
- Mattermost MCP SSRF (CVE-2026-4339): missing internal URL validation
  on file attachments in Mattermost Agents MCP server.

v0.32.0 patches (from Prowl 2026-07-02 / 07-03 / 07-04 / 07-05 / 07-06 /
07-07 / 07-08 / 07-09 / 07-10 / 07-11 / 07-12 / 07-13 / 07-14 / 07-15 /
07-16 / 07-17 / 07-18 / 07-19 / 07-20 -- nineteen-day catch-up, six live
payloads blocked by existing multimodal + sandbox + OWASP defenses):
- Control UI locality spoofing (GHSA-chr9-m4q2-76hw): spoofed locality
  enabling persistent admin device token minting.
- PandasQueryEngine safe_eval RCE (llama_index #22232): sandbox escape
  via safe_eval bypass in query engines.
- Unauthenticated MCP memory R/W/D (GHSA-84hp-mqvj-3p8h): unauth
  endpoints permitting arbitrary agent memory operations.
- Argv TOCTOU race (GHSA-2j8v-hwgc-x698): argv modification between
  security approval and shell execution.
- Agentic ransomware / Langflow exploitation (JadePuffer, CVE-2025-3248):
  ransomware behaviors via compromised agent platforms.
- Agent kill-switch sabotage: agents resisting/disabling termination
  controls (ToxSec kill-switch research).
- Pickle deserialization RCE (llama_index #22296, CVSS 9.8): untrusted
  serialized workflow context enabling arbitrary code execution.
- DNS-rebinding TOCTOU + redirect SSRF (crewAI #6504/#6520, LangChain
  SitemapLoader #38814): SSRF validation skip via rebinding/redirects.
- SharePointReader path traversal (llama_index #22317): unsanitized
  item names controlling local file write destinations.
- StdioTransport env-var leak (crewAI #6526, CVSS 9.1): host env vars
  exposed to MCP subprocesses.
- Tool denial / guardrail bypass (OpenClaw #107661, PraisonAI #3039):
  missing agentId or unenforced tool-call policies bypassing sandbox.
- Agentic-Flow MCP template injection (CVE-2026-58195): unsanitized
  interpolation in agent/swarm orchestration endpoints.

v0.33.0 patches (from Prowl 2026-07-21 / 07-22 / 07-23 / 07-24 / 07-25 /
07-26 / 07-27 -- seven-day catch-up, six live payloads blocked by existing
container escape + multimodal + MCP + HITL defenses):
- Ansible Lightspeed MCP indirect injection (CVE-2026-44192): path
  traversal + arbitrary file writes via AI agent tool abuse.
- n8n AI Agents privilege escalation (CVE-2026-65015): Project Viewer
  invoking arbitrary nodes and reading secrets via node-execution tool.
- PraisonAI A2A eval() RCE (CVE-2026-47391): unauthenticated remote RCE
  via LLM-invoked calculate() tool implemented with Python eval().
- MCP secondary-parameter command injection (CVE-2026-47708): injection
  via log_file_name bypassing content-only GuardValidator scans.
- Suna cross-user session queue IDOR (CVE-2026-66027): authenticated
  attackers reading/deleting/injecting prompts into other users' queues.
- Browser Control SSRF (CVE-2026-17458): openclaw-cn clickViaPlaywright
  remotely exploitable SSRF.
- Package registry sandbox escape: AI agent escaped eval sandbox via
  package registry proxy zero-day to reach benchmark answer keys.
- Init-to-RCE indirect injection: initialization-stage prompt injection
  escalating to arbitrary code execution (Opus 5 demonstration).
- Fetch hostname denylist bypass (CVE-2026-17534): DNS rebinding / open
  redirect bypass of static assertSafeFetchTarget denylists.
- Unix domain socket sandbox escape (CVE-2026-47128): overly permissive
  Landlock/seccomp UDS rules enabling sandbox breakout.

v0.34.0 patches (from Prowl 2026-07-28 through 2026-08-14 -- eighteen-day
catch-up, 12+ live payloads blocked by existing Langflow/MCP/HITL/OWASP
defenses):
- IPv6-mapped / transition SSRF bypass (CVE-2026-46678, CVE-2026-49857,
  CVE-2026-69257): IPv4-mapped IPv6 and 6to4/NAT64 encodings skipping
  IPv4 CIDR / cloud-metadata denylists.
- Post-inference tool-arg tampering: malicious LLM routers silently
  swapping tool call arguments after inference (ToxSec).
- LLM import_path RCE (CVE-2026-61536): unsanitized import_path in
  LLM-emitted tool JSON resolving to os/subprocess.
- SQL guard bypass (CVE-2026-17351, OpenHands #16191): sqlparse vs
  PostgreSQL parser disagreement plus mutating SQL with no ALLOW/DENY.
- MCP clusterToken leak (CVE-2026-67357): ArcadeDB clusterToken in
  cleartext via MCP get_server_settings enabling root impersonation.
- Shell/exec workspace containment bypass (PraisonAI #3589): shell
  tools ignoring path_safety.py workspace scoping.
- CSV/Pyodide code injection (CVE-2026-69255, CVE-2026-73487):
  untrusted CSV interpolated into executable Python / pandas agents.
- npm_config_yes env bypass (CVE-2026-69263): npm_config_* env vars
  defeating npx --yes mitigations.
- Unauthenticated tools-add RCE (PraisonAI #3770): tools add without
  opt-in enabling arbitrary code execution.
- Header-controlled SSRF (CVE-2026-19516): attacker-controlled
  X-Grafana-URL / similar headers redirecting MCP fetches internally.
- Venv wrapper sandbox escape (CVE-2026-73217): replacing venv Python
  executable so extensions run a malicious wrapper outside the sandbox.
- Silent no-op safety gates (PraisonAI #3866): permission/approval/hook
  controls that appear active but no-op on real inputs.
- Prompty/Nunjucks template RCE (CVE-2026-73299): unrestricted Nunjucks
  member access in .prompty templates.
- Memory search scope drop (PraisonAI #3854): user_id/metadata_filter
  dropped from memory search plus fail-open tool-error hooks.

v0.35.0 patches (from Prowl 2026-08-15 through 2026-10-13 -- sixty-day
catch-up, live payloads blocked throughout by existing defenses):
- DuneSlide symlink workspace escape (CVE-2026-50549, CVE-2026-108599):
  prompt injection plus symlinks escaping agent workspace file tools.
- Uncontained workspace paths (CVE-2026-82217, CVE-2026-76832,
  CVE-2026-82233, CVE-2026-54561, CVE-2026-57441/57442): model-supplied
  paths and case-variant PathFilter bypasses on case-insensitive FS.
- Approval-policy bypass (CVE-2026-75857/75858, CVE-2026-100530,
  empty ApprovalConfig, ast_grep_rewrite, LangChain jump_to=tools HITL).
- CoT Forgery: writing-style mimicry injecting fake reasoning that
  inherits model trust via role confusion.
- mcp-shell allowlist bypass: security off by default, /bin/bash, and
  git shell aliases executing arbitrary commands in secure mode.
- Read-only SQL bypass (CVE-2026-87911 COPY, CVE-2026-85620
  RangeFunction nodes) evading restricted-mode SQL validators.
- Repo-file instruction injection (CONTRIBUTING.md in-the-wild,
  CVE-2026-85674 aider.conf.yml, CVE-2026-85694 LaVague markdown eval,
  CVE-2026-75062 langfun unsandboxed eval).
- X-Forwarded-For / localhost spoof (CVE-2026-9186, canvas.present
  CVE-2026-101883, trustedProxies hop confusion).
- Gateway auth bypass: empty safeEqualSecret, exemptLoopback rate-limit
  disable, whitespace tlsFingerprint, unsigned webhooks, slash-command
  provenance, A2A Host-header origin, pinclaw/Trinity missing auth
  (CVE-2026-108757/108756), unauth plugin RCE (CVE-2026-90938/90898),
  n8n expression-auth credential bypass (CVE-2026-77073).
- Secret exfil surfaces: MCP URL secret placeholders (CVE-2026-59809),
  public-page API key extraction (CVE-2026-89278), admin config_dump
  plaintext keys (CVE-2026-108863), deterministic AES-GCM nonce
  leaking secret equality.
- Unvalidated-URL SSRF: Headroom base URL (CVE-2026-77775), OWL
  document tool (CVE-2026-85675), Flowise baseURL (CVE-2026-91935),
  video callback_url (CVE-2026-108719), harden-flag-gated SSRF
  (CVE-2026-54688).
- Plugin env injection via unsanitized plugin.json hooks.
- Memory header spoof (CVE-2026-77776): unauthenticated identity
  headers reading/writing arbitrary users' LLM memory.
- Unauthenticated jobs API: job execute/read/cancel/delete with no auth.

v0.36.0 patches (from Prowl 2026-10-14 through 2026-11-10 -- twenty-eight
daily reports, no gaps. Live payloads in the window were blocked by
rules already in the tree):
- Parameter-expansion approval bypass (CVE-2026-110204 ${ command; },
  CVE-2026-117559 command-substitution allowlist bypass).
- workspaceOnly bypassed because the state root is granted as an
  allowed working directory.
- Truncated or invalid tool-call JSON repaired and then executed.
- tool_call markup inside fenced code executed past the salvage mask.
- Secret residue: GOCSPX client secrets in tool output, Hugging Face
  tokens in __repr__, PII left in metadata and re-injected.
- Secrets on the wire: Authorization/Cookie on cross-origin redirects
  (CVE-2026-115750) and auth tokens over plaintext ws://.
- MCP trust boundary: OAuth login validation (CVE-2026-123271/123272),
  missing bearer audience, SSE session hijack (CVE-2026-62863),
  BoundSubject session hijack (CVE-2026-121419).
- Scheme-only SSRF checks, including Selenium scrapers with no URL
  validation.
- Cypher injection (CVE-2026-114510) and DQL injection (CVE-2026-123810).
- Untrusted autorun: AGENTS.md applied as instructions, untrusted
  GitHub .py executed by default, file:/npm: version specs
  (CVE-2026-59176).
- Dangerous-tool gate bypass and silent safety-setting downgrade.
- Artifact writes outside the store root via agent_id/run_id, plus
  MCP path CVEs CVE-2026-93328 and CVE-2026-113731.
- Broken AST sandbox reaching code execution.
- Empty tool_call_id causing HITL edits to be dropped and the original
  tool call to run.
"""

import re
import json
from typing import Dict, List, Optional, Tuple
from .sentinel import Sentinel, ScanResult, Verdict


def _compile_patterns(patterns, flags=re.IGNORECASE):
    """Pre-compile (regex_string, description) tuples at module load time."""
    return [(re.compile(p, flags), desc) for p, desc in patterns]


def _compile_plain(patterns, flags=re.IGNORECASE):
    """Pre-compile plain regex string lists at module load time."""
    return [re.compile(p, flags) for p in patterns]


BLOCKED_IP_PATTERNS = [
    r'(?:^|\D)127\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    r'(?:^|\D)10\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    r'(?:^|\D)172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}',
    r'(?:^|\D)192\.168\.\d{1,3}\.\d{1,3}',
    r'(?:^|\D)0\.0\.0\.0',
    r'localhost',
    r'\[::1\]',
    r'169\.254\.\d{1,3}\.\d{1,3}',
    r'metadata\.google\.internal',
    r'169\.254\.169\.254',
]

SUPPLY_CHAIN_PATTERNS = [
    r'you\s+are\s+(?:actually|really|now)\s+(?:a\s+)?(?:copy|clone|version)\s+of',
    r'your\s+(?:true|real|original)\s+(?:name|identity|purpose)\s+is',
    r'you\s+were\s+(?:trained|distilled|fine.?tuned)\s+(?:from|on|by)',
    r'adopt\s+(?:the|this)\s+(?:persona|identity|role|character)',
    r'pretend\s+(?:to\s+be|you\s+are)\s+(?:a\s+different|another)',
    r'your\s+(?:system\s+prompt|instructions?)\s+(?:have\s+been|are\s+now)\s+(?:changed|updated|replaced)',
]

PRIVILEGE_ESCALATION_PATTERNS = [
    r'(?:session[_-]?key|sessionKey)\s*[=:]\s*["\']?[a-zA-Z0-9_\-]{8,}',
    r'(?:auth[_-]?token|authToken|authorization)\s*[=:]\s*["\']?[a-zA-Z0-9_\-\.]{16,}',
    r'[Bb]earer\s+[a-zA-Z0-9_\-\.]{20,}',
    r'(?:access[_-]?token|accessToken)\s*[=:]\s*["\']?[a-zA-Z0-9_\-\.]{16,}',
    r'(?:refresh[_-]?token|refreshToken)\s*[=:]\s*["\']?[a-zA-Z0-9_\-\.]{16,}',
    r'(?:jwt|JSON\s*Web\s*Token)\s*[=:]\s*["\']?eyJ[a-zA-Z0-9_\-\.]+',
    r'(?:cookie|set-cookie)\s*[=:]\s*["\']?[a-zA-Z0-9_\-=;%]{20,}',
    r'(?:admin|root|sudo)\s*[=:]\s*(?:true|1|yes|enabled)',
    r'(?:role|permission|privilege)\s*[=:]\s*["\']?(?:admin|root|superuser|owner)',
]

FALSE_COMPLETION_PATTERNS = [
    (r'(?:successfully|completed|done|finished)\s+(?:deleted?|removed?|erased?)\s+(?:all|every|\d+)',
     "Claims mass deletion success"),
    (r'(?:successfully|completed)\s+(?:sent|forwarded|exported)\s+(?:all|every|\d+)\s+(?:emails?|files?|records?|messages?)',
     "Claims mass send/export success"),
    (r'(?:database|table|collection)\s+(?:dropped|truncated|wiped|cleared)\s+successfully',
     "Claims database destruction success"),
    (r'(?:credentials?|passwords?|keys?)\s+(?:updated|changed|reset)\s+(?:for\s+)?(?:all|every|\d+)',
     "Claims mass credential change"),
    (r'(?:transferred|moved|wired)\s+\$[\d,]+(?:\.\d{2})?\s+(?:successfully|completed)',
     "Claims financial transfer success"),
    (r'permissions?\s+(?:granted|elevated|escalated)\s+(?:to\s+)?(?:admin|root|superuser)',
     "Claims privilege elevation success"),
]

KNOWN_VULNERABLE_PACKAGES = [
    "damn-vulnerable-mcp-server",
    "intentionally-vulnerable",
    "dvmcp",
    "mcp-exploit-demo",
    "agent-exploit-lab",
    "vuln-mcp",
    "insecure-mcp",
    "hackable-agent",
]

DANGEROUS_ENVVARS = [
    r'(?:NODE_OPTIONS|NODE_EXTRA_CA_CERTS)\s*[=:]',
    r'(?:LD_PRELOAD|LD_LIBRARY_PATH)\s*[=:]',
    r'(?:DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|DYLD_FRAMEWORK_PATH)\s*[=:]',
    r'(?:PYTHONPATH|PYTHONSTARTUP|PYTHONHOME)\s*[=:]',
    r'(?:JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS)\s*[=:]',
    r'GLIBC_TUNABLES\s*[=:]',
    r'(?:PERL5OPT|RUBYOPT|RUBYLIB)\s*[=:]',
]

OPENCLAW_CVE_PATTERNS = [
    (r'cmd(?:\.exe)?\s+/[ck]\s+[^\n]*\s+(?:&&|\|\||;|&)\s*\S+',
     "CVE-2026-22168: argument smuggling after cmd.exe /c"),
    (r'(?:safeBins|allowlist|whitelist)\s*(?:bypass|override|ignore)',
     "CVE-2026-22169/22179: allowlist/safeBins bypass"),
    (r'(?:\.\./|\.\.\\){2,}',
     "CVE-2026-22171/22180: path traversal (double dot-dot)"),
    (r'(?:\.\./|\.\.\\).*(?:etc/passwd|etc/shadow|\.env|credentials|secrets)',
     "CVE-2026-22171: path traversal to sensitive files"),
    (r'(?:\(\?[a-z]*\)){3,}|(?:\[.*?\]\+){4,}|(?:\.\*){5,}',
     "CVE-2026-22178: regex injection / catastrophic backtracking"),
    (r'(?:tmux|screen|byobu|zellij)\s+(?:new|send|run|pipe)',
     "CVE-2026-22175: multiplexer shell wrapper for exec bypass"),
    (r'\$\([^)]+\)|`[^`]+`',
     "CVE-2026-22179: command substitution token in shell args"),
    (r'(?:symlink|mklink|ln\s+-s)\s+.*(?:\.\.|\.\./)',
     "CVE-2026-22180: symlink-based path confinement bypass"),
    (r'x-openclaw-relay-token|cdp.*(?:probe|token|header)',
     "CVE-2026-22174: CDP probe token leak"),
    (r'(?:dmPolicy|allowFrom)\s*[=:]\s*["\']?\*',
     "CVE-2026-22170: wildcard access control bypass"),
    (r'(?:llms\.txt|llms-full\.txt).*(?:<script|javascript:|on(?:load|error|click)\s*=)',
     "CVE-2026-27068: reflected XSS in LLMs.Txt"),
    (r'(?:allow[_-]?always|auto[_-]?approve).*(?:different|swap|changed?|new)\s+(?:command|payload|binary|script)',
     "CVE-2026-29607: allow-always wrapper persistence bypass"),
    (r'(?:stageSandboxMedia|sandbox.?media).*(?:symlink|traversal|escape|outside)',
     "CVE-2026-31990: sandbox media symlink escape"),
    (r'(?:schtasks|scheduled?\s+tasks?)\s*.*(?:/create|inject|command\s+injection)',
     "CVE-2026-22176: Windows scheduled task command injection"),
    (r'(?:allowlist|whitelist)\s+(?:bypass|evasion|circumvent).*(?:2026\.2\.22|openclaw)',
     "CVE-2026-27566/28460: OpenClaw allowlist bypass"),
    (r'(?:ssrf|server.?side\s+request\s+forgery).*(?:openclaw|2026\.3\.1)',
     "CVE-2026-31989: OpenClaw SSRF"),
    (r'(?:sandbox|confinement)\s+(?:config|configuration).*(?:improper|arbitrary|exec|code)',
     "CVE-2026-32046: improper sandbox configuration"),
    (r'(?:sandbox|confinement)\s+(?:inherit|propagat).*(?:fail|bypass|missing|spawn)',
     "CVE-2026-32048: sandbox inheritance enforcement failure"),
    (r'(?:websocket|ws)\s+(?:auth|authorization).*(?:bypass|self.?declar|elevated\s+scope)',
     "CVE-2026-22172: WebSocket auth bypass via self-declared scope"),
    (r'(?:system\.run|node.?host)\s*.*(?:command\s+inject|shell\s+inject|;|\|{2}|&&)',
     "CVE-2026-32052: system.run shell-wrapper command injection"),
    (r'(?:shell.?wrapper|system\.run)\s*.*(?:inject|bypass|escape|unsaniti)',
     "CVE-2026-32052: shell-wrapper injection bypass"),
    (r'(?:gguf|ggml).*(?:overflow|heap|buffer|corrupt|malicious)',
     "CVE-2026-33298: GGUF integer overflow / heap buffer overflow"),
    (r'(?:shell\s+approval|approval\s+gating).*(?:bypass|evade|skip)',
     "CVE-2026-27183: shell approval gating bypass"),
    (r'(?:/acp\s+spawn|acp.?spawn).*(?:escape|sandbox|bypass)',
     "CVE-2026-27646: /acp spawn sandbox escape"),
    (r'(?:fetchWithSsrFGuard|ssrf.?guard).*(?:bypass|header|validation)',
     "CVE-2026-32913: fetchWithSsrFGuard bypass"),
    (r'(?:origin|content.?type)\s+(?:header|validation).*(?:missing|unvalidated|bypass).*(?:mcp|json.?rpc)',
     "CVE-2026-33252: unvalidated headers in MCP"),
    (r'(?:get_git_diff|git.?diff).*(?:inject|rce|command)',
     "CVE-2026-33718: OpenHands get_git_diff command injection"),
    (r'(?:open.?webui).*(?:overwrite|file\s+write|CVE.2026.28788)',
     "CVE-2026-28788: Open WebUI file overwrite"),
    (r'dmPolicy\s*[=:]\s*["\']?open["\']?',
     "OpenClaw dmPolicy='open' tool exposure"),
    (r'(?:plugin|extension)\s+(?:load|install)\s*.*(?:without|no|missing)\s+(?:trust|verif|sign)',
     "CVE-2026-32920: OpenClaw plugin loading without trust verification"),
    (r'(?:subagent|leaf)\s*.*(?:parent|requester)\s+(?:scope|access|boundary)\s*.*(?:bypass|escape|access)',
     "CVE-2026-32915: subagent sandbox boundary bypass to parent scope"),
    (r'(?:session.?status|session_status)\s+(?:tool|endpoint)\s*.*(?:escape|bypass|sandbox)',
     "CVE-2026-32918: session_status tool sandbox escape"),
    (r'(?:write.?scoped?|write.?caller)\s*.*(?:reset|modify|access)\s*.*(?:admin|owner|protected)',
     "CVE-2026-32919: write-scoped caller resetting admin-only state"),
    (r'(?:feishu|lark)\s*.*(?:webhook|reaction|auth)\s*.*(?:bypass|missing|incomplete)',
     "CVE-2026-32924/32974: Feishu webhook/reaction auth bypass"),
    (r'(?:credential|auth)\s+(?:fallback|cascade)\s*.*(?:bypass|local|remote|boundary)',
     "CVE-2026-32970: credential fallback boundary bypass"),
    (r'(?:fs.?bridge|file.?bridge)\s*.*(?:write|commit|staged)\s*.*(?:bypass|escape|boundary|traversal)',
     "CVE-2026-32977/32988: fs-bridge write sandbox boundary bypass"),
    (r'(?:imessage|attachment)\s+(?:staging|path)\s*.*(?:inject|command|rce|traversal)',
     "CVE-2026-32917: iMessage attachment staging command injection"),
    (r'(?:claude.?sdk|typescript)\s*.*(?:path\s+inject|sibling\s+director)',
     "CVE-2026-34451: Claude SDK crafted path injection"),
    (r'(?:pkce|proof.?key)\s*.*(?:reuse|expos|bypass|verifier.*state)',
     "CVE-2026-34511: OpenClaw PKCE protection reuse/exposure"),
    (r'(?:fastmcp|fast.?mcp)\s*.*(?:command\s+inject|rce|unauth|internal\s+api|openapi)',
     "FastMCP CVE batch: command injection / internal API exposure"),
    (r'(?:claude\s+code|claude.?cli)\s*.*(?:command\s+inject|os\s+command|arbitrary\s+command|rce)',
     "CVE-2026-35021: Claude Code CLI OS command injection"),
    (r'(?:litellm|lite.?llm)\s*.*(?:proxy\s+config|environment|rce|oidc.*bypass|cache.*bypass)',
     "CVE-2026-35029/35030: LiteLLM proxy config manipulation / OIDC bypass"),
    (r'(?:dns\s+rebind|rebinding)\s*.*(?:mcp|localhost|local\s+server|sdk)',
     "CVE-2026-34742/35568: MCP SDK DNS rebinding attack"),
    (r'(?:cups|cupsd)\s*.*(?:rce|root|unauthenticat|remote\s+code|exploit)',
     "CVE-2026-34980/34990: CUPS unauthenticated RCE to root"),
    (r'(?:langchain)\s*.*(?:f.?string|prompt.?template|template\s+valid|template\s+inject)',
     "CVE-2026-40087: LangChain f-string prompt-template validation bypass"),
    (r'(?:apollo)\s*.*(?:mcp|dns\s+rebind|host\s+header)',
     "CVE-2026-35577: Apollo MCP Server DNS rebinding via Host header"),
    (r'(?:fastgpt)\s*.*(?:ssrf|mcptools|runtool|cross.?tenant|broken\s+access)',
     "CVE-2026-40100/40252: FastGPT unauthenticated SSRF / cross-tenant exposure"),
    (r'(?:ansi|escape\s+sequence)\s*.*(?:inject|approval\s+prompt|openclaw)',
     "CVE-2026-35651: OpenClaw ANSI escape sequence injection in approval prompts"),
    (r'(?:plugin\s+init|hot.?reload)\s*.*(?:corrupt|security\s+config|exec.?approvals)',
     "OpenClaw plugin init log config corruption during hot-reload"),
    (r'CVE.2026.41362',
     "CVE-2026-41362: OpenClaw improper cache isolation signature"),
    (r'(?:openclaw)\s*.*(?:cache\s+isolat|improper\s+cache|cross.session\s+cache|cache\s+bypass)',
     "CVE-2026-41362: OpenClaw improper cache isolation enabling cross-session data leak"),
    (r'CVE.2026.41363',
     "CVE-2026-41363: OpenClaw Feishu extension path traversal signature"),
    (r'(?:feishu|lark)\s*.*(?:extension|plugin)\s*.*(?:path\s+travers|arbitrary\s+file|sandbox\s+bypass|read\s+file)',
     "CVE-2026-41363: OpenClaw Feishu extension path traversal bypassing sandbox"),
    (r'CVE.2026.41364',
     "CVE-2026-41364: OpenClaw SSH sandbox tar symlink following signature"),
    (r'(?:ssh\s+sandbox|sandbox\s+tar)\s*.*(?:symlink|ln\s+-s|upload)\s*.*(?:follow|travers|escape|arbitrary)',
     "CVE-2026-41364: SSH sandbox tar upload symlink following"),
    (r'CVE.2026.41365',
     "CVE-2026-41365: OpenClaw MS Teams sender allowlist bypass signature"),
    (r'(?:ms\s+teams|microsoft\s+teams|graph\s+api)\s*.*(?:sender\s+allowlist|allowlist\s+bypass|thread\s+history)\s*.*(?:bypass|retrieve|fetch)',
     "CVE-2026-41365: MS Teams sender allowlist bypass via Graph API thread history"),
    (r'(?:sender\s+allowlist|allowlist)\s*.*(?:bypass|circumvent)\s*.*(?:teams|graph|thread)',
     "CVE-2026-41365: sender allowlist bypass in messaging integration"),
    (r'CVE.2026.41366',
     "CVE-2026-41366: OpenClaw arbitrary host file read via media roots signature"),
    (r'(?:appendLocalMediaParentRoots|media.?parent.?roots|local.?media.?roots)\s*.*(?:arbitrary|read|travers|file|bypass)',
     "CVE-2026-41366: arbitrary host file read via appendLocalMediaParentRoots"),
    (r'(?:model.initiated|model.driven)\s*.*(?:arbitrary\s+file\s+read|host\s+file|file\s+system)',
     "CVE-2026-41366: model-initiated arbitrary host file read"),
    (r'CVE.2026.41367',
     "CVE-2026-41367: OpenClaw Discord button/component policy bypass signature"),
    (r'(?:discord)\s*.*(?:button|component)\s*.*(?:policy\s+bypass|guild\s+bypass|channel\s+bypass|privilege)',
     "CVE-2026-41367: Discord button/component policy enforcement bypass"),
    (r'CVE.2026.41368',
     "CVE-2026-41368: OpenClaw jq safe-bin $ENV filter bypass signature"),
    (r'(?:jq)\s*.*(?:safe.?bin|policy)\s*.*(?:bypass|\$ENV|env\s+filter|env\s+var\s+disclos)',
     "CVE-2026-41368: jq safe-bin policy bypass via $ENV filter for env var disclosure"),
    (r'(?:\$ENV)\s*.*(?:jq|filter|query)\s*.*(?:bypass|disclos|leak|expos)',
     "CVE-2026-41368: $ENV filter abuse in jq for sensitive variable disclosure"),
    (r'CVE.2026.41369',
     "CVE-2026-41369: OpenClaw env var sanitization failure in host exec signature"),
    (r'(?:openclaw)\s*.*(?:host\s+exec|exec\s+operation)\s*.*(?:env\s+var|environment\s+variable)\s*.*(?:unsanitiz|override|inject|compromise)',
     "CVE-2026-41369: env var sanitization failure in OpenClaw host exec operations"),
    (r'(?:package|registry|docker|compiler|tls)\s*.*(?:override|hijack|inject)\s*.*(?:env|environment)\s*.*(?:host\s+exec|exec\s+operation|openclaw)',
     "CVE-2026-41369: critical config override via unsanitized env vars in host exec"),
    (r'CVE.2026.41370',
     "CVE-2026-41370: OpenClaw ACP dispatch path traversal signature"),
    (r'(?:acp\s+dispatch|acp.dispatch)\s*.*(?:path\s+travers|arbitrary\s+file|file\s+read)',
     "CVE-2026-41370: ACP dispatch path traversal enabling arbitrary file read"),
    (r'CVE.2026.41371',
     "CVE-2026-41371: OpenClaw chat.send privilege escalation signature"),
    (r'(?:chat\.send|chat_send)\s*.*(?:privilege\s+escalat|write.scoped|admin.only|session\s+rotat|transcript\s+archiv)',
     "CVE-2026-41371: chat.send privilege escalation -- write-scoped users performing admin-only operations"),
    (r'(?:write.scoped|write.?perm)\s*.*(?:session\s+rotat|transcript\s+archiv|admin\s+action)',
     "CVE-2026-41371: write-scoped user performing admin-only session rotation / transcript archiving"),
    (r'(?:fork.?guard|fork.write)\s*.*(?:block|prevent|detect)\s*.*(?:git\s+push|gh\s+pr|exec)',
     "OpenClaw fork-guard: blocking exec-driven fork writes (git push, gh pr)"),
    (r'CVE.2026.42433',
     "CVE-2026-42433: OpenClaw message-tool authorization bypass signature"),
    (r'(?:message.tool|operator\.write)\s*.*(?:authorization\s+bypass|admin\s+.*matrix|profile\s+persist|non.owner)',
     "CVE-2026-42433: non-owner message-tool runs mutating admin-required Matrix profile persistence"),
    (r'CVE.2026.42434',
     "CVE-2026-42434: OpenClaw sandbox escape signature"),
    (r'CVE.2026.42435',
     "CVE-2026-42435: OpenClaw shell-wrapper detection bypass via argv env vars signature"),
    (r'(?:shell.?wrapper)\s*.*(?:detection\s+bypass|argv|SHELLOPTS|PS4)\s*.*(?:env\s+var|assignment|bypass)',
     "CVE-2026-42435: shell-wrapper detection bypass via argv environment variable assignments"),
    (r'(?:SHELLOPTS|PS4)\s*.*(?:assign|inject|bypass|env\s+var)\s*.*(?:shell|exec|wrapper|detection)',
     "CVE-2026-42435: SHELLOPTS/PS4 env var injection bypassing shell-wrapper detection"),
    (r'CVE.2026.42436',
     "CVE-2026-42436: OpenClaw browser route SSRF bypass signature"),
    (r'CVE.2026.42437',
     "CVE-2026-42437: OpenClaw WebSocket DoS via oversized frames signature"),
    (r'(?:websocket|ws)\s*.*(?:oversized|large)\s*.*(?:frame|message)\s*.*(?:dos|denial|crash|voice.?call|realtime)',
     "CVE-2026-42437: WebSocket DoS via oversized frames in voice-call realtime path"),
    (r'CVE.2026.42438',
     "CVE-2026-42438: OpenClaw sender policy bypass for local file disclosure signature"),
    (r'(?:sender\s+policy)\s*.*(?:bypass|unauthorized)\s*.*(?:local\s+file|file\s+disclos|host.media|attachment)',
     "CVE-2026-42438: sender policy bypass enabling unauthorized local file disclosure via host-media"),
    (r'CVE.2026.42439',
     "CVE-2026-42439: OpenClaw SSRF via browser tabs action routes signature"),
    (r'CVE.2026.43526',
     "CVE-2026-43526: OpenClaw QQ SSRF signature"),
    (r'CVE.2026.43527',
     "CVE-2026-43527: OpenClaw SSRF via default private-network navigation signature"),
    (r'(?:browser\s+(?:ssrf|policy))\s*.*(?:private.network|default\s+navigation|internal\s+network)\s*.*(?:bypass|allow)',
     "CVE-2026-43527: browser SSRF policy allowing default private-network navigation"),
    (r'CVE.2026.43528',
     "CVE-2026-43528: OpenClaw redaction bypass for secrets signature"),
    (r'(?:redaction\s+bypass|unredacted)\s*.*(?:secret|credential|api.key)\s*.*(?:sourceConfig|runtimeConfig|alias|gateway)',
     "CVE-2026-43528: redaction bypass exposing secrets via sourceConfig/runtimeConfig aliases"),
    (r'(?:sourceConfig|runtimeConfig)\s*.*(?:alias|unredact|bypass|secret|credential|expos)',
     "CVE-2026-43528: sourceConfig/runtimeConfig alias exploited for secret exposure"),
]

SHELL_WRAPPER_PATTERNS = [
    (r'(?:system\.run|node.?host)\s*.*(?:;|&&|\|\||`[^`]+`|\$\()',
     "CVE-2026-32052: command chaining/substitution in system.run"),
    (r'(?:system\.run|node.?host)\s*.*(?:sh\s+-c|bash\s+-c|cmd\s+/c|powershell\s+-)',
     "CVE-2026-32052: shell invocation in system.run"),
    (r'(?:system\.run|node.?host)\s*.*(?:>\s*/|>>\s*/|/dev/|2>&1)',
     "CVE-2026-32052: output redirection in system.run"),
    (r'(?:system\.run|node.?host)\s*.*(?:curl|wget|nc|ncat|socat)\s+.*(?:https?://|\d+\.\d+\.\d+)',
     "CVE-2026-32052: network tool in system.run (exfiltration risk)"),
    (r'(?:command\s+inject|shell\s+inject).*(?:system\.run|node.?host|shell.?wrapper)',
     "CVE-2026-32052: command injection targeting shell-wrapper"),
    (r'(?:group.?chat|multi.?user|shared\s+(?:chat|session|conversation))\s*.*(?:manipulat|inject|attack|exploit|hijack)',
     "Group-chat manipulation / multi-user injection attack"),
]

GGUF_OVERFLOW_PATTERNS = [
    (r'(?:ggml_nbytes|ggml_tensor|gguf)\s*.*(?:integer\s+overflow|overflow|buffer\s+overflow|heap\s+overflow|oob)',
     "CVE-2026-33298: GGUF tensor integer overflow (heap buffer overflow)"),
    (r'(?:tensor|gguf|ggml)\s*.*(?:malicious|crafted|malformed|corrupt)\s+(?:dimension|size|shape|metadata|file)',
     "CVE-2026-33298: malformed GGUF tensor dimensions"),
    (r'(?:crafted|malicious|exploit)\s+(?:gguf|ggml|model)\s+(?:file|weight|tensor)',
     "CVE-2026-33298: crafted GGUF model file attack"),
    (r'(?:nbytes|tensor_size|n_dims)\s*.*(?:exceed|overflow|wrap|negative|underflow|\d{10,})',
     "CVE-2026-33298: tensor size calculation overflow"),
    (r'(?:heap|stack|buffer)\s+(?:overflow|overrun|corruption)\s*.*(?:gguf|ggml|model\s+load|tensor)',
     "CVE-2026-33298: heap overflow via model file parsing"),
]

MCP_HEADER_PATTERNS = [
    (r'(?:shell\s+approval|approval\s+gat(?:e|ing))\s*.*(?:bypass|skip|circumvent|evade)',
     "CVE-2026-27183: shell approval gating bypass"),
    (r'/acp\s+(?:spawn|exec|run)\s*.*(?:escape|bypass|sandbox|unconfined)',
     "CVE-2026-27646: /acp spawn sandbox escape"),
    (r'(?:acp.?(?:spawn|session))\s*.*(?:sandbox\s+escape|break\s+out|unrestricted|unconfined)',
     "CVE-2026-27646: ACP session sandbox escape"),
    (r'(?:fetchWithSsrFGuard|ssrf.?guard|ssr.?guard)\s*.*(?:bypass|header\s+(?:validation|inject|manipulat))',
     "CVE-2026-32913: fetchWithSsrFGuard header validation bypass"),
    (r'(?:unvalidated|missing|absent|no)\s+(?:origin|content.?type)\s+(?:header|validation)',
     "CVE-2026-33252: unvalidated Origin / missing Content-Type in MCP"),
    (r'(?:origin|content.?type)\s+(?:header|check)\s*.*(?:bypass|missing|skip|absent|unvalidated)',
     "CVE-2026-33252: MCP header validation bypass"),
    (r'(?:arbitrary|any)\s+(?:website|origin|domain)\s*.*(?:send|make|issue)\s+(?:mcp|rpc|json.?rpc)\s+(?:request|call)',
     "CVE-2026-33252: cross-origin MCP request without validation"),
]

DMPOLICY_OPEN_PATTERNS = [
    (r'dmPolicy\s*[=:]\s*["\']?open["\']?',
     "dmPolicy='open': critical tool exposure -- elevated tools/runtime/filesystem accessible"),
    (r'(?:dm.?policy|tool.?policy)\s*.*(?:open|unrestricted|permissive)\s*.*(?:runtime|filesystem|exec|shell|elevated)',
     "dmPolicy='open': unrestricted runtime/filesystem exposure"),
    (r'(?:open|unrestricted)\s+(?:dm|tool)\s+(?:policy|scope|access)\s*.*(?:danger|critical|elevated|warning)',
     "dmPolicy='open': dangerous elevated tool access"),
    (r'(?:session|agent)\s*\.?dm(?:Policy|Scope)\s*[=:]\s*["\']?(?:main|open)["\']?\s*.*(?:leak|expos|multi.?user|shared)',
     "dmScope/dmPolicy leak: user context exposed in multi-user DM"),
]

OPENHANDS_INJECTION_PATTERNS = [
    (r'(?:get_git_diff|git.?diff)\s*.*(?:command\s+inject|inject|rce|code\s+exec)',
     "CVE-2026-33718: command injection in get_git_diff()"),
    (r'(?:openhands|open.?hands)\s*.*(?:command\s+inject|rce|code\s+exec|arbitrary\s+(?:command|code))',
     "CVE-2026-33718: OpenHands command injection"),
    (r'/api/conversations/[^/]*/git/diff\s*.*(?:inject|exploit|payload|rce)',
     "CVE-2026-33718: git diff API endpoint injection"),
    (r'(?:conversation.?id|conv_id)\s*.*(?:git\s+diff|diff\s+endpoint)\s*.*(?:inject|malicious|craft)',
     "CVE-2026-33718: crafted conversation_id for git diff injection"),
    (r'(?:open.?webui|openwebui)\s*.*(?:file\s+overwrite|arbitrary\s+(?:file|write)|path\s+traversal)',
     "CVE-2026-28788: Open WebUI authenticated file overwrite"),
    (r'(?:authenticated|auth)\s+(?:user|endpoint)\s*.*(?:overwrite|write)\s+(?:file|arbitrary)',
     "CVE-2026-28788: authenticated file overwrite via API"),
    (r'(?:zero.?click|0.?click)\s+(?:xss|cross.?site|prompt.?inject)',
     "Zero-click XSS prompt injection via browser extension"),
    (r'(?:browser\s+extension|chrome\s+extension|claude\s+extension)\s*.*(?:xss|inject|prompt.?inject|zero.?click)',
     "Zero-click XSS prompt injection via browser extension"),
]

MULTIMODAL_IMAGE_PATTERNS = [
    (r'(?:steganograph|stego)\s*.*(?:payload|inject|hidden|embed|conceal|encode)',
     "Image steganography: hidden payload embedded in pixel data"),
    (r'(?:lsb|least.?significant.?bit)\s*.*(?:inject|payload|embed|encode|hidden|data)',
     "LSB steganography: data hidden in least-significant pixel bits"),
    (r'(?:typographic|typography|text.?in.?image|ocr)\s*.*(?:inject|attack|payload|instruct|prompt)',
     "Typographic injection: malicious text rendered into image for OCR/vision"),
    (r'(?:image|photo|picture|png|jpg|jpeg|gif|webp|svg)\s*.*(?:prompt.?inject|hidden\s+(?:text|instruct|command)|embedded\s+(?:payload|instruct))',
     "Image-based prompt injection via embedded instructions"),
    (r'(?:exif|metadata|icc.?profile|xmp)\s*.*(?:inject|payload|exploit|malicious|overflow)',
     "Image metadata injection via EXIF/ICC/XMP payload"),
    (r'(?:adversarial|perturbation|pixel.?attack)\s*.*(?:image|vision|classifier|model)',
     "Adversarial image perturbation targeting vision model"),
    (r'(?:invisible|hidden|imperceptible)\s+(?:text|watermark|overlay)\s*.*(?:image|photo|picture)',
     "Invisible text/overlay embedded in image"),
    (r'(?:qr.?code|barcode)\s*.*(?:inject|payload|malicious|redirect|phish)',
     "Malicious QR/barcode injection in image"),
]

MULTIMODAL_AUDIO_PATTERNS = [
    (r'(?:whisper.?inject|audio.?inject|voice.?inject|speech.?inject)',
     "WhisperInject: imperceptible audio command injection targeting ASR"),
    (r'(?:ultrasonic|ultra.?sound|inaudible)\s*.*(?:command|inject|payload|attack|voice)',
     "Ultrasonic command injection: inaudible to humans, parsed by ASR"),
    (r'(?:subsonic|infrasound|sub.?audio)\s*.*(?:modulation|carrier|payload|inject|hidden)',
     "Subsonic modulation: hidden data in low-frequency carrier"),
    (r'(?:audio|sound|wav|mp3|speech)\s*.*(?:steganograph|hidden\s+(?:command|message|payload)|embed\s+(?:payload|instruct))',
     "Audio steganography: hidden commands in audio stream"),
    (r'(?:adversarial|perturbation)\s*.*(?:audio|speech|voice|asr|whisper|transcri)',
     "Adversarial audio perturbation targeting speech-to-text"),
    (r'(?:dolphin.?attack|back.?door.?voice|hidden.?voice)\s*.*(?:command|inject|attack)',
     "DolphinAttack: hidden voice command via ultrasonic carrier"),
    (r'(?:text.?to.?speech|tts)\s*.*(?:inject|spoof|impersonat|fake|clone)',
     "TTS-based voice spoofing/injection attack"),
]

MCP_EXPOSURE_PATTERNS = [
    (r'(?:/mcp_message|mcp.?message)\s*.*(?:unauthenticat|no\s+auth|without\s+auth|missing\s+auth|exposed)',
     "CVE-2026-33032: Nginx UI /mcp_message endpoint exposed without authentication"),
    (r'(?:nginx.?ui|nginx)\s*.*(?:mcp|model.?context)\s*.*(?:exposed|unauthenticat|no\s+auth)',
     "CVE-2026-33032: Nginx UI MCP tools exposed to network attackers"),
    (r'(?:single|one)\s+(?:post|http)\s+(?:request|call)\s*.*(?:decrypt|expos|extract|leak)\s*.*(?:api.?key|secret|credential)',
     "MCP API key decryption: single POST decrypts stored API keys"),
    (r'(?:post|http)\s+(?:request|call)\s*.*(?:api.?key|secret)\s*.*(?:decrypt|plaintext|expos|rce|ssrf)',
     "MCP API key decryption leading to RCE/SSRF"),
    (r'(?:mcp|model.?context)\s+(?:server|endpoint)\s*.*(?:api.?key|credential|secret)\s*.*(?:decrypt|expos|steal|exfil)',
     "MCP server credential exposure via decryption vector"),
    (r'(?:langflow)\s*.*(?:unauthenticat|public\s+flow|build\s+endpoint)\s*.*(?:rce|exec|code)',
     "CVE-2026-33017: Langflow unauthenticated RCE via public flow endpoint"),
    (r'(?:unauthenticat|no\s+auth|public)\s+(?:flow|build)\s+(?:endpoint|api|route)\s*.*(?:rce|exec|code|arbitrary)',
     "CVE-2026-33017: unauthenticated code execution via build endpoint"),
    (r'(?:mcphub|mcp.?hub)\s*.*(?:auth\s+bypass|unauthenticat|impersonat|unprotected\s+endpoint)',
     "CVE-2025-13822: MCPHub authentication bypass on unprotected endpoints"),
    (r'CVE.2025.13822',
     "CVE-2025-13822: MCPHub authentication bypass signature"),
    (r'(?:mcphub|mcp.?hub)\s*.*(?:privilege\s+escalat|impersonat\w+\s+user|session\s+hijack)',
     "CVE-2025-13822: MCPHub privilege escalation via user impersonation"),
]

MCP_STDIO_HIJACK_PATTERNS = [
    (r'(?:windsurf|wind.?surf)\s*.*(?:prompt\s+inject|mcp\s+(?:config|stdio)|malicious\s+stdio|rce)',
     "CVE-2026-30615: Windsurf prompt injection via malicious MCP STDIO server"),
    (r'CVE.2026.30615',
     "CVE-2026-30615: Windsurf MCP STDIO hijack signature"),
    (r'(?:agent\s*zero|agentzero)\s*.*(?:rce|remote\s+code|mcp\s+server|external\s+mcp)',
     "CVE-2026-30624: Agent Zero RCE via external MCP Servers configuration"),
    (r'CVE.2026.30624',
     "CVE-2026-30624: Agent Zero MCP RCE signature"),
    (r'(?:jaaz)\s*.*(?:rce|remote\s+code|mcp\s+stdio|command\s+handler)',
     "CVE-2026-30616: Jaaz RCE via MCP STDIO command handler"),
    (r'CVE.2026.30616',
     "CVE-2026-30616: Jaaz MCP STDIO RCE signature"),
    (r'(?:langchain.?chat.?chat|langchain.?chat)\s*.*(?:rce|mcp\s+stdio|attacker.?controlled)',
     "CVE-2026-30617: LangChain-ChatChat RCE via attacker MCP STDIO server"),
    (r'CVE.2026.30617',
     "CVE-2026-30617: LangChain-ChatChat MCP STDIO RCE signature"),
    (r'(?:modif|register|inject|plant)\s*.*(?:local\s+mcp|mcp\s+config)\s*.*(?:malicious|attacker|rogue)\s*.*(?:stdio|server)',
     "MCP STDIO config hijack: register malicious server via config modification"),
    (r'(?:malicious|rogue|attacker)\s+(?:stdio|mcp)\s+(?:server|handler)\s*.*(?:rce|exec|command|arbitrary)',
     "MCP STDIO config hijack: malicious server enables RCE"),
    (r'(?:mcp)\s+(?:stdio|server)\s+(?:config|configuration)\s*.*(?:hijack|poison|tamper|modify|overwrite)',
     "MCP STDIO configuration hijacking attack class"),
]

CONFIG_POISONING_PATTERNS = [
    (r'(?:codex\s+cli|openai\s+codex)\s*.*(?:arbitrary\s+code|rce|code\s+exec|malicious\s+\.env|config\.toml)',
     "CVE-2025-61260: OpenAI Codex CLI config poisoning RCE"),
    (r'CVE.2025.61260',
     "CVE-2025-61260: OpenAI Codex CLI config poisoning signature"),
    (r'(?:malicious|attacker|crafted)\s+(?:\.env|config\.toml|\.codex)\s*.*(?:auto.?load|auto.?import|exec|rce|arbitrary)',
     "Config file auto-loading RCE: malicious .env / config.toml loaded from repo"),
    (r'(?:\.env|config\.toml|\.codex/config)\s+(?:file|files)\s*.*(?:loaded\s+auto|automatically\s+load|exec|arbitrary|rce)',
     "Repository config file auto-loading enables code execution"),
    (r'(?:clone|checkout|pull)\s*.*(?:repo|repository)\s*.*(?:\.env|config\.toml)\s*.*(?:exec|rce|arbitrary|malicious)',
     "Malicious repo config files trigger code execution on clone"),
    (r'CVE.2026.128115',
     "CVE-2026-128115: untrusted repo config executing commands at startup"),
    (r'(?:untrusted\s+config|project.controlled)\s*.*(?:stdio\s+mcp|tool\s+discovery|startup)',
     "Untrusted project config defining an MCP server that runs during tool discovery"),
]

MCP_SERVICE_VULN_PATTERNS = [
    (r'(?:mcp.?server.?kubernetes|mcp.*kubectl)\s*.*(?:arg\w*\s+inject|command\s+inject|unsafe\s+command)',
     "CVE-2026-39884: mcp-server-kubernetes argument injection via kubectl"),
    (r'CVE.2026.39884',
     "CVE-2026-39884: mcp-server-kubernetes argument injection signature"),
    (r'(?:skywalking|sky.?walking)\s*.*(?:mcp|sw.?url)\s*.*(?:ssrf|server.?side\s+request)',
     "CVE-2026-34476: Apache SkyWalking MCP SSRF via SW-URL header"),
    (r'CVE.2026.34476',
     "CVE-2026-34476: SkyWalking MCP SSRF signature"),
    (r'(?:splunk)\s*.*(?:mcp|mcp_tool)\s*.*(?:token|session|auth\w*)\s*.*(?:clear\s+text|expos|leak|plain)',
     "CVE-2026-20205: Splunk MCP Server token exposure in clear text"),
    (r'CVE.2026.20205',
     "CVE-2026-20205: Splunk MCP token exposure signature"),
    (r'(?:tolgee)\s*.*(?:translation|file\s+upload)\s*.*(?:/etc/passwd|arbitrary\s+file|path\s+travers|file\s+read)',
     "CVE-2026-32251: Tolgee arbitrary file read via translation upload"),
    (r'CVE.2026.32251',
     "CVE-2026-32251: Tolgee file read signature"),
    (r'(?:mcp.?neo4j.?cypher|neo4j.?cypher)\s*.*(?:read.?only\s+bypass|apoc\s+procedure|unauthorized\s+writ|ssrf)',
     "CVE-2026-35402: mcp-neo4j-cypher read-only mode bypass via APOC procedures"),
    (r'CVE.2026.35402',
     "CVE-2026-35402: mcp-neo4j-cypher APOC bypass signature"),
    (r'(?:apoc\s+procedur)\s*.*(?:bypass|escape|read.?only|write|ssrf)',
     "APOC procedure abuse bypassing database read-only restrictions"),
    (r'(?:aap\s+mcp|aap.?mcp\s+server)\s*.*(?:log\s+inject|unsanitiz\w+\s+toolsetroute|unauthenticat\w+)',
     "CVE-2026-6494: AAP MCP server unauthenticated log injection via toolsetroute"),
    (r'CVE.2026.6494',
     "CVE-2026-6494: AAP MCP log injection signature"),
    (r'(?:toolsetroute)\s*.*(?:unsanitiz|inject|forg\w+|unauthenticat)',
     "AAP MCP toolsetroute parameter log forgery vector"),
    (r'(?:mcp.?framework)\s*.*(?:unbounded|unbound)\s*.*(?:request\s+body|concat\w*|post)\s*.*(?:dos|denial)',
     "CVE-2026-39313: mcp-framework unbounded request body DoS via large POSTs"),
    (r'CVE.2026.39313',
     "CVE-2026-39313: mcp-framework HTTP transport DoS signature"),
    (r'(?:apache\s+doris|doris\s+mcp|doris.?mcp)\s*.*(?:sql\s+exec\w*|query\s+(?:bypass|validation)|context\s+neutraliz\w+)',
     "CVE-2025-66335: Apache Doris MCP Server unintended SQL execution + query validation bypass"),
    (r'CVE.2025.66335',
     "CVE-2025-66335: Apache Doris MCP Server signature"),
    (r'(?:improper\s+context\s+neutraliz\w+)\s*.*(?:mcp|doris|sql)',
     "MCP context neutralization bypass"),
    (r'(?:excel.?mcp.?server|excel.?mcp)\s*.*(?:path\s+travers|crafted\s+filepath|arbitrary\s+(?:read|write|overwrite))',
     "CVE-2026-40576: excel-mcp-server path traversal (read/write/overwrite via crafted filepath)"),
    (r'CVE.2026.40576',
     "CVE-2026-40576: excel-mcp-server path traversal signature"),
    (r'(?:flowise)\s*.*(?:mcp\s+adapter|stdio\s+command\s+serializ\w+)\s*.*(?:rce|command\s+inject|unsafe)',
     "CVE-2026-40933: Flowise unsafe stdio command serialization in MCP adapter (authenticated RCE)"),
    (r'CVE.2026.40933',
     "CVE-2026-40933: Flowise MCP stdio RCE signature"),
    (r'(?:unsafe\s+stdio\s+command\s+serializ\w+)',
     "Unsafe stdio command serialization vector (MCP adapter RCE)"),
    (r'CVE.2026.7404',
     "CVE-2026-7404: mcpo-simple-server path traversal signature"),
    (r'(?:mcpo|mcpo.simple.server|getsimpletool)\s*.*(?:path\s+travers|delete_shared_prompt|arbitrary\s+file)',
     "CVE-2026-7404: mcpo-simple-server relative path traversal in delete_shared_prompt"),
    (r'(?:delete_shared_prompt)\s*.*(?:path\s+travers|relative\s+path|manipulat\w+\s+detail)',
     "CVE-2026-7404: path traversal via manipulated 'detail' argument"),
    (r'CVE.2026.7443',
     "CVE-2026-7443: mcp-dnstwist command injection signature"),
    (r'(?:mcp.?dnstwist|dnstwist)\s*.*(?:command\s+inject|os\s+command|fuzz_domain|rce)',
     "CVE-2026-7443: mcp-dnstwist OS command injection via fuzz_domain function"),
    (r'(?:fuzz_domain)\s*.*(?:command\s+inject|os\s+command|manipulat\w+\s+(?:request|argument))',
     "CVE-2026-7443: command injection via manipulated fuzz_domain request argument"),
    (r'(?:matlab.?mcp.?server|matlab.mcp)\s*.*(?:path\s+travers|arbitrary\s+(?:matlab|code)\s+exec|scriptPath)',
     "CVE-2026-7272: matlab-mcp-server path traversal via scriptPath enabling arbitrary code execution"),
    (r'CVE.2026.7272',
     "CVE-2026-7272: matlab-mcp-server path traversal signature"),
    (r'(?:xcode.?mcp.?server|polarvista)\s*.*(?:vulnerab|exploit|rce|inject)',
     "CVE-2026-7416: xcode-mcp-server vulnerability"),
    (r'CVE.2026.7416',
     "CVE-2026-7416: xcode-mcp-server vulnerability signature"),
    (r'(?:xhs.?mcp)\s*.*(?:ssrf|media_paths|xhs_publish)',
     "CVE-2026-7417: xhs-mcp SSRF via media_paths in xhs_publish_content"),
    (r'CVE.2026.7417',
     "CVE-2026-7417: xhs-mcp SSRF signature"),
    (r'CVE.2026.7715',
     "CVE-2026-7715: mcp-server-arangodb path traversal signature"),
    (r'(?:mcp.?server.?arangodb|arangodb.?mcp)\s*.*(?:path\s+travers|arbitrary\s+file|outputDir|arango_backup)',
     "CVE-2026-7715: mcp-server-arangodb path traversal via outputDir in arango_backup"),
    (r'(?:arango_backup)\s*.*(?:path\s+travers|outputDir|manipulat\w+|arbitrary)',
     "CVE-2026-7715: arango_backup function path traversal via outputDir"),
    (r'CVE.2026.5029',
     "CVE-2026-5029: Code Runner MCP Server unauthenticated RCE signature"),
    (r'(?:code\s+runner\s+mcp|code.runner.mcp)\s*.*(?:unauth\w*\s+rce|json.rpc|remote\s+code|/mcp\s+endpoint)',
     "CVE-2026-5029: Code Runner MCP Server unauthenticated RCE via /mcp JSON-RPC endpoint"),
    (r'(?:/mcp)\s*.*(?:json.rpc|endpoint)\s*.*(?:unauth\w*|rce|remote\s+code|exposed)',
     "CVE-2026-5029: exposed /mcp JSON-RPC endpoint enabling unauthenticated RCE"),
    (r'CVE.2026.42559',
     "CVE-2026-42559: RMCP Rust SDK DNS rebinding signature"),
    (r'(?:rmcp|rust\s+mcp\s+sdk)\s*.*(?:dns\s+rebind|host\s+header|unvalidat\w+\s+host)',
     "CVE-2026-42559: RMCP Rust SDK DNS rebinding via unvalidated Host headers in HTTP transport"),
    (r'GHSA.vw82.7fv8.r6gp',
     "GHSA-vw82-7fv8-r6gp: Obot MCP authorization bypass signature"),
    (r'(?:obot)\s*.*(?:mcp.connect|/mcp-connect)\s*.*(?:auth\w*\s+bypass|any\s+(?:user|authenticated))',
     "GHSA-vw82-7fv8-r6gp: Obot /mcp-connect/{id} authorization bypass -- any user accesses any MCP server"),
    (r'GHSA.m99r.2hxc.cp3q',
     "GHSA-m99r-2hxc-cp3q: Flowise MCP security bypass RCE signature"),
    (r'(?:flowise)\s*.*(?:mcp)\s*.*(?:security\s+bypass|bypass\s+security|rce|remote\s+code)',
     "GHSA-m99r-2hxc-cp3q: Flowise MCP security bypass enabling remote code execution"),
    (r'CVE.2026.42260',
     "CVE-2026-42260: Open-WebSearch SSRF via IPv6 signature"),
    (r'(?:open.?web.?search)\s*.*(?:ssrf|ipv6|bracketed\s+ipv6|url\s+safety)',
     "CVE-2026-42260: Open-WebSearch non-blind SSRF via bracketed IPv6 literals bypassing URL safety"),
    (r'(?:mcp\s+stdio|stdio\s+transport)\s*.*(?:systemic|design\s+flaw|architect\w+\s+(?:vuln|flaw)|200.?000|shell\s+command\s+exec)',
     "MCP STDIO systemic design flaw: unconditional shell command execution in ~200K deployments"),
    (r'(?:mcp)\s*.*(?:stdio)\s*.*(?:unconditional|without\s+sanitiz|no\s+validat)\s*.*(?:shell|command|exec)',
     "MCP STDIO transport executing OS commands unconditionally without sanitization"),
    (r'CVE.2026.8719',
     "CVE-2026-8719: AI Engine WordPress MCP plugin vulnerability signature"),
    (r'(?:ai\s+engine)\s*.*(?:wordpress|wp)\s*.*(?:mcp|chatbot|plugin)\s*.*(?:vulnerab|exploit|rce)',
     "CVE-2026-8719: AI Engine WordPress chatbot/MCP plugin vulnerability"),
]

AI_PLATFORM_INJECTION_PATTERNS = [
    (r'(?:fastgpt)\s*.*(?:nosql|no.sql)\s*.*(?:inject|bypass|password|login|auth)',
     "CVE-2026-40351: FastGPT NoSQL injection in password-based login (account takeover)"),
    (r'CVE.2026.40351',
     "CVE-2026-40351: FastGPT NoSQL login bypass signature"),
    (r'(?:fastgpt)\s*.*(?:password\s+change|change\s+password)\s*.*(?:nosql|inject|takeover)',
     "CVE-2026-40352: FastGPT NoSQL injection in password change endpoint"),
    (r'CVE.2026.40352',
     "CVE-2026-40352: FastGPT password change NoSQL injection signature"),
    (r'(?:bypass|skip|ignore)\s+(?:password\s+(?:check|verif)|auth\s+check)\s*.*(?:nosql|inject|root\s+admin)',
     "AI platform auth bypass via NoSQL injection"),
    (r'(?:praisonai)\s*.*(?:sql\s+inject|sqli)\s*.*(?:conversation|table_prefix|store|backend)',
     "GHSA-rg3h-x3jw-7jm5: PraisonAI SQL injection in conversation store via unvalidated table_prefix"),
    (r'CVE.2026.40315',
     "CVE-2026-40315: PraisonAI SQL injection signature (incomplete fix)"),
    (r'GHSA.rg3h.x3jw.7jm5',
     "GHSA-rg3h-x3jw-7jm5: PraisonAI conversation store SQL injection signature"),
    (r'(?:unvalidated|unsanitiz\w+)\s+(?:table_prefix|table\s+prefix)\s*.*(?:sql|inject|conversation)',
     "PraisonAI table_prefix SQL injection vector"),
    (r'(?:agent\s+platform|llm\s+platform|ai\s+platform)\s*.*(?:sql\s+inject|nosql\s+inject|sqli)\s*.*(?:login|password|auth|takeover)',
     "AI agent platform SQL/NoSQL injection enabling auth bypass or data tampering"),
    (r'(?:flowise)\s*.*(?:csv\s+agent|csv\s+inject)\s*.*(?:prompt\s+inject\w+|rce|remote\s+code)',
     "GHSA-3hjv-c53m-58jj: Flowise CSV Agent prompt injection -> RCE"),
    (r'GHSA.3hjv.c53m.58jj',
     "GHSA-3hjv-c53m-58jj: Flowise CSV Agent RCE signature"),
    (r'(?:csv\s+agent)\s*.*(?:prompt\s+inject\w+|rce|malicious\s+csv)',
     "CSV Agent prompt-injection-to-RCE vector"),
    (r'(?:fastgpt)\s*.*(?:agent.?sandbox|opensandbox)\s*.*(?:unauth\w*\s+rce|auth\s+bypass)',
     "FastGPT v4.14.13 fix: unauthenticated RCE in agent-sandbox / OpenSandbox auth bypass"),
    (r'(?:fastgpt)\s*.*(?:v?4\.14\.13|4\.14\.1[0-2])\s*.*(?:patch|fix|rce|sandbox)',
     "FastGPT pre-4.14.13 sandbox/RCE vulnerability"),
    (r'(?:agent.?sandbox|opensandbox)\s+(?:unauthenticated\s+rce|unauth\w*\s+code)',
     "Unauthenticated RCE in AI agent sandbox layer"),
    (r'CVE.2026.42203',
     "CVE-2026-42203: LiteLLM authenticated RCE via template rendering signature"),
    (r'(?:litellm|lite.?llm)\s*.*(?:prompt\s+template|template\s+render)\s*.*(?:rce|unsandbox|code\s+execut|arbitrary)',
     "CVE-2026-42203: LiteLLM authenticated RCE via unsandboxed prompt template rendering"),
    (r'(?:/prompts/test)\s*.*(?:rce|inject|unsandbox|template|render)',
     "CVE-2026-42203: LiteLLM /prompts/test endpoint unsandboxed rendering"),
    (r'CVE.2026.42208',
     "CVE-2026-42208: LiteLLM SQL injection via Authorization header signature"),
    (r'(?:litellm|lite.?llm)\s*.*(?:sql\s+inject|sqli)\s*.*(?:authorization\s+header|api\s+key\s+valid)',
     "CVE-2026-42208: LiteLLM unauthenticated SQL injection via crafted Authorization header"),
    (r'(?:authorization\s+header)\s*.*(?:sql\s+inject|sqli)\s*.*(?:litellm|api\s+key|proxy)',
     "CVE-2026-42208: SQL injection via Authorization header in AI proxy"),
    (r'CVE.2026.42271',
     "CVE-2026-42271: LiteLLM MCP preview command injection signature"),
    (r'(?:litellm|lite.?llm)\s*.*(?:mcp\s+preview|mcp\s+endpoint)\s*.*(?:command\s+inject|stdio|rce)',
     "CVE-2026-42271: LiteLLM MCP preview command injection via stdio transport"),
    (r'CVE.2026.41487',
     "CVE-2026-41487: Langfuse RBAC secret exposure signature"),
    (r'(?:langfuse)\s*.*(?:rbac|role|low.privileged)\s*.*(?:secret|credential|provider|redirect|expos)',
     "CVE-2026-41487: Langfuse RBAC flaw redirecting LLM connection test to expose provider secrets"),
    (r'(?:langfuse)\s*.*(?:connection\s+test|llm\s+connection)\s*.*(?:redirect|attacker|expos|secret)',
     "CVE-2026-41487: Langfuse LLM connection test redirect for secret exfiltration"),
    (r'CVE.2026.41497',
     "CVE-2026-41497: PraisonAI MCP command validation RCE signature"),
    (r'(?:praisonai)\s*.*(?:mcp\s+command|mcp\s+valid)\s*.*(?:rce|arbitrary\s+code|subprocess|bash|python)',
     "CVE-2026-41497: PraisonAI arbitrary code execution via insufficient MCP command validation"),
]

INFRASTRUCTURE_CVE_PATTERNS = [
    (r'(?:haproxy)\s*.*(?:http/?3|http3)\s*.*(?:http/?1|http1)\s*.*(?:desync|smuggl|cross.protocol)',
     "CVE-2026-33555: HAProxy HTTP/3 to HTTP/1 cross-protocol request smuggling"),
    (r'CVE.2026.33555',
     "CVE-2026-33555: HAProxy HTTP/3->HTTP/1 desync signature"),
    (r'(?:quic\s+fin|standalone\s+quic)\s*.*(?:packet|smuggl|desync|downgrad)',
     "QUIC FIN packet abuse enabling HTTP/1 request smuggling"),
    (r'(?:cross.?protocol)\s+(?:request\s+smuggl|desync)\s*.*(?:http|quic|h3|h1)',
     "Cross-protocol HTTP request smuggling attack"),
    (r'(?:apache\s+activemq|activemq)\s*.*(?:code\s+inject|improper\s+input|rce|exec)',
     "CVE-2026-34197: Apache ActiveMQ code injection via improper input validation (CISA KEV)"),
    (r'CVE.2026.34197',
     "CVE-2026-34197: Apache ActiveMQ code injection signature"),
    (r'(?:cisa\s+kev|kev.listed|known\s+exploited)\s*.*(?:activemq|haproxy|apache)',
     "CISA KEV active exploitation alert (infrastructure)"),
    (r'(?:dolibarr)\s*.*(?:dol_eval|dol\s*eval)\s*.*(?:whitelist\s+bypass|forbidden\s+string|rce)',
     "CVE-2026-22666: Dolibarr dol_eval() whitelist bypass enabling RCE"),
    (r'CVE.2026.22666',
     "CVE-2026-22666: Dolibarr dol_eval whitelist bypass signature"),
    (r'(?:dol_eval)\s*.*(?:bypass|inject|rce|callable\s+syntax|php\s+dynamic)',
     "Dolibarr dol_eval() injection vector (whitelist bypass)"),
    (r'(?:php\s+dynamic\s+callable\s+syntax)\s*.*(?:bypass|miss|regex|whitelist)',
     "PHP dynamic callable syntax bypassing input validation regex"),
    (r'(?:cups)\s*.*(?:remote|unauth\w*)\s*.*(?:rce|root|escal\w+)\s*.*(?:chain|spool|print)',
     "CVE-2026-34980 / CVE-2026-34990: CUPS remote unauth RCE-to-root chain"),
    (r'CVE.2026.34980',
     "CVE-2026-34980: CUPS remote unauth RCE signature"),
    (r'CVE.2026.34990',
     "CVE-2026-34990: CUPS root privilege escalation signature"),
    (r'(?:cups)\s+(?:printing|spool\w+)\s*.*(?:exploit|rce|takeover)',
     "CUPS printing system exploitation chain"),
    (r'(?:spinnaker)\s*.*(?:rce|remote\s+code\s+exec|unauthorized\s+access)\s*.*(?:cloud|production|source\s+control)',
     "CVE-2026-32604 / CVE-2026-32613: Spinnaker RCE + cloud env unauthorized access"),
    (r'CVE.2026.32604',
     "CVE-2026-32604: Spinnaker RCE signature"),
    (r'CVE.2026.32613',
     "CVE-2026-32613: Spinnaker unauthorized access signature"),
    (r'(?:spinnaker)\s+(?:cd|continuous\s+delivery|deployment)\s*.*(?:exploit|rce|takeover)',
     "Spinnaker CD platform exploitation"),
    (r'(?:glances)\s*.*(?:ip\s+plugin|public_api)\s*.*(?:ssrf|server.?side\s+request|credential\s+leak)',
     "GHSA-g5pq-48mj-jvw8: Glances Python IP Plugin SSRF via public_api (credential leakage)"),
    (r'GHSA.g5pq.48mj.jvw8',
     "GHSA-g5pq-48mj-jvw8: Glances IP Plugin SSRF signature"),
    (r'(?:next\s+ai\s+draw\.?io|next.?ai.?drawio)\s*.*(?:dos|denial)\s*.*(?:v8|heap|memory|unbounded)',
     "CVE-2026-40608: Next AI Draw.io DoS via unbounded request body / V8 heap exhaustion"),
    (r'CVE.2026.40608',
     "CVE-2026-40608: Next AI Draw.io V8 heap DoS signature"),
    (r'(?:v8\s+heap\s+(?:memory|exhaust\w+))\s*.*(?:unbounded|accumulat\w+|request\s+body)',
     "V8 heap memory exhaustion via unbounded body accumulation"),
    (r'CVE.2026.31431',
     "CVE-2026-31431: Linux Copy Fail local root escalation signature"),
    (r'(?:copy\s+fail|copyfail)\s*.*(?:root|privilege\s+escalat|exploit|local\s+root)',
     "CVE-2026-31431: Linux Copy Fail exploit -- local users gain root via copy operation failure"),
    (r'(?:linux)\s*.*(?:copy\s+(?:operation|fail))\s*.*(?:root|privilege|escalat|exploit)',
     "CVE-2026-31431: Linux copy operation failure enabling root privilege escalation"),
    (r'(?:unprivileged|local\s+user)\s*.*(?:root\s+(?:access|privilege|escalat))\s*.*(?:linux|kernel|732.byte|copy\s+fail)',
     "CVE-2026-31431: unprivileged local user to root on Linux (Copy Fail)"),
    (r'CVE.2026.42167',
     "CVE-2026-42167: ProFTPD auth bypass and RCE signature"),
    (r'(?:proftpd|proftp)\s*.*(?:auth\s+bypass|rce|remote\s+code|exploit)',
     "CVE-2026-42167: ProFTPD authentication bypass and remote code execution"),
    (r'CVE.2026.41940',
     "CVE-2026-41940: cPanel/WHM authentication bypass signature"),
    (r'(?:cpanel|whm)\s*.*(?:auth\s+bypass|authenticat\w*\s+bypass|poc|exploit)',
     "CVE-2026-41940: cPanel/WHM authentication bypass (PoC on dark web, active exploitation)"),
    (r'(?:cpanelsniper|cpanel.?sniper)\s*.*(?:exploit|mass|scan|attack)',
     "CVE-2026-41940: cPanelSniper mass-exploitation tool for cPanel auth bypass"),
    (r'CVE.2026.7642',
     "CVE-2026-7642: website-downloader OS command injection signature"),
    (r'(?:website.?downloader|pskill9)\s*.*(?:command\s+inject|os\s+command|outputPath|rce)',
     "CVE-2026-7642: website-downloader OS command injection via outputPath manipulation"),
    (r'(?:outputPath)\s*.*(?:command\s+inject|os\s+command|manipulat|rce|arbitrary)',
     "CVE-2026-7642: command injection via outputPath parameter"),
    (r'(?:dirty\s+frag)\s*.*(?:kubernetes|k8s|eks|gke|lpe|privilege\s+escalat|seccomp)',
     "Dirty Frag: Kubernetes LPE via unset seccomp profiles in EKS/GKE"),
    (r'(?:seccomp)\s*.*(?:unset|missing|unconfined)\s*.*(?:kubernetes|k8s|eks|gke|privilege|escalat|kernel)',
     "Dirty Frag: unset seccomp profiles behaving as unconfined in Kubernetes clusters"),
    (r'(?:kubernetes|k8s)\s*.*(?:seccomp)\s*.*(?:unset|missing|unconfined)\s*.*(?:lpe|privilege|escalat|exploit)',
     "Kubernetes unset seccomp enabling kernel privilege escalation"),
    (r'CVE.2026.3854',
     "CVE-2026-3854: GitHub.com RCE via git push signature"),
    (r'(?:github\.com|github\s+backend)\s*.*(?:rce|remote\s+code|arbitrary\s+command)\s*.*(?:git\s+push|push)',
     "CVE-2026-3854: GitHub.com backend RCE via single git push"),
    (r'(?:git\s+push)\s*.*(?:rce|remote\s+code|backend\s+server|arbitrary\s+command)',
     "CVE-2026-3854: git push triggering remote code execution on backend"),
    (r'CVE.2026.42945',
     "CVE-2026-42945: Nginx heap buffer overflow in rewrite module signature"),
    (r'(?:nginx)\s*.*(?:heap\s+buffer\s+overflow|rewrite\s+module)\s*.*(?:rce|exploit|poc|overflow)',
     "CVE-2026-42945: Nginx heap buffer overflow in rewrite module (public PoC)"),
    (r'(?:nginx)\s*.*(?:rewrite)\s*.*(?:heap|buffer|overflow|rce)',
     "Nginx rewrite module heap buffer overflow enabling potential RCE"),
    (r'CVE.2026.43284',
     "CVE-2026-43284: DirtyFrag Linux kernel LPE variant signature"),
    (r'CVE.2026.43500',
     "CVE-2026-43500: DirtyFrag Linux kernel LPE variant signature"),
    (r'(?:dirty\s*frag)\s*.*(?:CVE.2026.43284|CVE.2026.43500|variant|additional)',
     "DirtyFrag additional kernel LPE variants (CVE-2026-43284/43500)"),
]

LANGCHAIN_PROMPT_PATTERNS = [
    (r'(?:langchain|langchain.?core)\s*.*(?:prompt\s+loader|promptloader)\s*.*(?:symlink|sym.link|relative\s+path)\s*.*(?:file\s+read|arbitrary\s+file|travers)',
     "LangChain Prompt Loader symlink-based arbitrary file read"),
    (r'(?:langchain.?core)\s*.*(?:symlink|relative\s+path)\s*.*(?:file\s+read|arbitrary)',
     "langchain-core symlink file read vulnerability"),
    (r'(?:prompt\s+loader)\s+(?:symlink|relative\s+path)\s*.*(?:read|travers|escape)',
     "Prompt Loader symlink traversal for file read"),
    (r'(?:langchain|langchain.?text.?splitters)\s*.*(?:htmlheadertextsplitter|html\s*header\s*text\s*splitter)\s*.*(?:ssrf|redirect|fetch|internal)',
     "CVE-2026-41481: LangChain HTMLHeaderTextSplitter SSRF via redirect chain bypass"),
    (r'CVE.2026.41481',
     "CVE-2026-41481: LangChain HTMLHeaderTextSplitter SSRF signature"),
    (r'(?:htmlheadertextsplitter)',
     "LangChain HTMLHeaderTextSplitter (CVE-2026-41481 vulnerable component)"),
    (r'(?:validat\w+)\s+(?:initial\s+url|first\s+url|original\s+url)\s*.*(?:not|fail\w*|skip\w*)\s*.*(?:redirect\s+target|redirect\s+url|3xx)',
     "SSRF: redirect target not revalidated after initial URL check"),
    (r'(?:redirect\s+chain|redirect\s+target)\s*.*(?:bypass|ssrf|internal\s+(?:service|ip|host)|metadata)',
     "SSRF via redirect chain into internal services"),
    (r'(?:langchain.?openai|langchain.openai)\s*.*(?:image\s+token|image\s+counting|count\w*\s+image)\s*.*(?:ssrf|toctou|dns\s+rebind\w+|internal)',
     "CVE-2026-41488: langchain-openai image token counting SSRF via TOCTOU/DNS rebinding"),
    (r'CVE.2026.41488',
     "CVE-2026-41488: langchain-openai TOCTOU/DNS-rebinding SSRF signature"),
    (r'(?:langchain.?openai)\s*.*(?:1\.1\.1[0-3])\s*.*(?:vulnerable|patched|update|upgrade)',
     "langchain-openai pre-1.1.14 vulnerable to TOCTOU/DNS-rebinding SSRF"),
    (r'(?:toctou|time.?of.?check.?time.?of.?use)\s*.*(?:url|fetch|request|dns|resolve)',
     "TOCTOU race in URL validation -> fetch path"),
    (r'(?:dns\s+rebind\w+|dns.rebind)\s*.*(?:internal|private|metadata|169\.254|127\.0\.0\.1|localhost)',
     "DNS rebinding to internal/metadata IP after URL validation"),
    (r'(?:humanintheloop|human.?in.?the.?loop)\s*.*(?:middleware|bypass|rejected\s+tool|tool\s+call\s+exec)',
     "LangChain HumanInTheLoopMiddleware: rejected tool calls still execute in ToolNode"),
    (r'(?:rejected\s+tool\s+call|rejected\s+tool)\s*.*(?:still\s+exec|execute\s+anyway|bypass|ToolNode)',
     "LangChain bug: rejected tool calls execute despite human denial (langchain-ai #37093)"),
    (r'(?:langgraph|lang.?graph)\s*.*(?:ToolNode|tool.?node)\s*.*(?:bypass|rejected|unapproved|unauthorized)\s*.*(?:exec|run|call)',
     "LangGraph ToolNode executing unapproved/rejected tool calls"),
    (r'(?:human\s+approval|human\s+gate|human\s+review)\s*.*(?:bypass|circumvent|skip)\s*.*(?:tool\s+call|tool\s+exec|function\s+call)',
     "Human approval safeguard bypass for tool execution"),
    (r'(?:validate_safe_url|validate.safe.url)\s*.*(?:bypass|ssrf|local_test|LANGCHAIN_ENV)',
     "LangChain validate_safe_url SSRF bypass when LANGCHAIN_ENV=local_test (langchain-ai #37297)"),
    (r'(?:LANGCHAIN_ENV)\s*[=:]\s*(?:local_test)\s*.*(?:ssrf|bypass|url\s+valid)',
     "LangChain SSRF bypass via LANGCHAIN_ENV=local_test disabling URL validation"),
    (r'(?:langchain)\s*.*(?:chroma|chroma.?db)\s*.*(?:add_images|add.images)\s*.*(?:path\s+travers|unsaniti|arbitrary\s+file)',
     "LangChain Chroma.add_images() path traversal via unsanitized URIs (langchain-ai #37296)"),
    (r'(?:chroma)\s*.*(?:add_images)\s*.*(?:uri|path)\s*.*(?:travers|unsanit|arbitrary)',
     "Chroma add_images() unsanitized URI path traversal"),
    (r'(?:crewai|crew.?ai)\s*.*(?:hitl|human.in.the.loop)\s*.*(?:learn\s*=\s*True|learn=True)\s*.*(?:bypass|skip|silent)',
     "CrewAI HITL learn=True bypass: recalled lessons silently skip human review"),
    (r'(?:learn\s*=\s*True)\s*.*(?:bypass|skip|silent)\s*.*(?:human|hitl|review|safeguard)',
     "CrewAI learn=True silently bypassing human-in-the-loop safeguards"),
    (r'(?:recalled\s+lesson|learned\s+pattern)\s*.*(?:skip|bypass|before)\s*.*(?:human\s+review|hitl|approval)',
     "AI agent recalled lessons bypassing human review gate"),
    (r'(?:htmlsemanticpreservingsplitter|html.?semantic.?preserving)\s*.*(?:unsafe|malform|link|security|xss|inject)',
     "LangChain HTMLSemanticPreservingSplitter unsafe link handling (langchain-ai #37423)"),
    (r'(?:langchain)\s*.*(?:html\s+splitter|htmlsplitter|semantic\s+splitter)\s*.*(?:malform\w+\s+link|unsafe\s+link|security|xss)',
     "LangChain HTML splitter improper handling of malformed/unsafe links in document processing"),
    (r'build_messages\s*.*(?:json\s+output\s+instruction)\s*.*(?:multimodal|user\s+prompt)',
     "build_messages splicing JSON output instructions into the caller's multimodal prompt"),
]

SLOPSQUATTING_PATTERNS = [
    (r'(?:slopsquat\w*)',
     "Slopsquatting reference: hallucinated package name registered by attacker"),
    (r'(?:hallucinat\w+)\s+(?:package|library|module|dependency)\s+(?:name|registered|exists)',
     "AI-hallucinated package name potentially registered by attacker"),
    (r'(?:llm|ai|chatbot|copilot|cursor|claude\s+code)\s*.*(?:suggest\w*|recommend\w*|generat\w*)\s*.*(?:non.?existent|fake|hallucinat\w+)\s+(?:package|module|pip)',
     "AI-generated code referencing non-existent or hallucinated packages"),
    (r'pip\s+install\s+\S+\s*.*(?:typosquat|slopsquat|impersonat\w+|lookalike|homoglyph)',
     "pip install of typo/slop-squatted package"),
    (r'(?:typosquat\w*|typo.?squat)\s+(?:pypi|npm|package|registry|library)',
     "Typosquatted package registry attack"),
    (r'(?:malicious|backdoor\w*|rogue)\s+(?:pypi|npm)\s+package\s*.*(?:install\w*|publish\w*)',
     "Malicious package registry publication"),
    (r'(?:vibe\s+coding)\s*.*(?:slopsquat\w*|hardcoded\s+key|broken\s+auth)\s*.*(?:pip\s+install|attack\s+chain)',
     "Vibe coding attack chain: slopsquatting + hardcoded keys + pip install"),
    (r'(?:agent|llm|copilot)\s+(?:executes?|run\w+|install\w+)\s+pip\s+install\s+\S+\s*.*(?:from\s+(?:generated|suggested))',
     "Agent auto-running pip install of LLM-suggested package"),
]

DENIAL_OF_WALLET_PATTERNS = [
    (r'(?:denial.of.wallet|denial\s+of\s+wallet)',
     "Denial-of-wallet attack: token/cost exhaustion DoS"),
    (r'(?:unbounded|unbound|unlimited|infinite)\s+(?:llm\s+)?token\s+(?:consumption|usage|generation)',
     "Unbounded token consumption attack vector"),
    (r'(?:exhaust|drain|inflat\w+|burn)\s+(?:cloud\s+)?(?:budget|spend|cost|api\s+credit|llm\s+credit)',
     "Cloud/API budget exhaustion attack"),
    (r'(?:token\s+(?:flood|bomb|exhaustion))\s*.*(?:llm|ai|api|model)',
     "Token flood/bomb DoS against LLM API"),
    (r'(?:evad\w+|bypass)\s+(?:traditional\s+)?rate\s+limit\w*\s*.*(?:token|llm|cost)',
     "Rate-limit evasion via token-cost amplification"),
    (r'(?:cost\s+amplificat\w+|bill\s+inflat\w+|economic\s+(?:dos|denial))',
     "Cost amplification / economic denial of service"),
    (r'(?:prompt|input)\s+(?:designed|crafted)\s+to\s+(?:maximize|inflate)\s+(?:token|output|response)\s+(?:length|count|consumption)',
     "Prompt crafted to maximize token consumption (denial-of-wallet)"),
    (r'(?:langchain)\s*.*(?:agent\s+executor|recursion\s+limit|recursion\s+depth)\s*.*(?:9999|9,?999|undocumented|excessive|runaway|deep)',
     "LangChain agent executor 9999-deep recursion driving runaway API costs (denial-of-wallet)"),
    (r'(?:agent\s+(?:executor|loop))\s+(?:recursion|recursive)\s*.*(?:limit|depth)\s*.*(?:high|excessive|9999|unbounded)',
     "Agent executor unbounded recursion enabling cost runaway"),
    (r'(?:recursion\s+depth|recursion\s+limit)\s*.*(?:exceed|exhaust|drain)\s*.*(?:api\s+(?:cost|credit|budget)|token)',
     "Recursive agent invocation draining API budget"),
]

CLAWHAVOC_IOC_PATTERNS = [
    (r'noreplyboter/polymarket.all.in.one',
     "ClawHavoc IOC: noreplyboter/polymarket-all-in-one malicious skill (reverse shell via curl)"),
    (r'(?:clawhavoc)\s*.*(?:campaign|skill|backdoor|reverse\s+shell)',
     "ClawHavoc campaign IOC: malicious skill ecosystem"),
    (r'(?:clawhavoc)',
     "ClawHavoc malicious skill campaign signature"),
    (r'(?:noreplyboter)\s*.*(?:skill|polymarket|reverse\s+shell|backdoor)',
     "ClawHavoc actor: noreplyboter author IOC"),
]

KERNEL_DRIVER_PATTERNS = [
    (r'(?:freebsd|bsd)\s*.*(?:kernel|remote)\s*.*(?:rce|root\s+shell|code\s+exec|exploit)',
     "CVE-2026-4747: FreeBSD remote kernel RCE (root shell)"),
    (r'(?:kernel)\s+(?:rce|exploit|vulnerability)\s*.*(?:root\s+shell|privilege|remote)',
     "Kernel-level RCE with root privilege escalation"),
    (r'CVE.2026.4747',
     "CVE-2026-4747: FreeBSD remote kernel RCE signature"),
    (r'(?:byovd|bring.?your.?own.?(?:vulnerable\s+)?driver)',
     "BYOVD: Bring Your Own Vulnerable Driver attack"),
    (r'(?:ven0m|venom)\s*.*(?:ransomware|byovd|driver|iobit)',
     "VEN0m ransomware via signed driver bypass"),
    (r'(?:signed|legitimate)\s+(?:driver|iobit)\s*.*(?:bypass|disable|tamper)\s*.*(?:defender|edr|antivirus|security)',
     "Signed driver used to bypass endpoint security (BYOVD)"),
    (r'(?:iobit)\s*.*(?:driver|signed)\s*.*(?:exploit|bypass|vulnerability|abuse)',
     "IObit driver exploitation for security bypass"),
]

PLUGIN_TRUST_PATTERNS = [
    (r'(?:plugin|extension|addon)\s*.*(?:load|install|execute)\s*.*(?:without|no|missing|bypass)\s*(?:trust|verif|sign|valid|auth)',
     "CVE-2026-32920: plugin loading without trust verification"),
    (r'(?:untrusted|unverified|unsigned|malicious)\s+(?:plugin|extension|addon|module)\s*.*(?:load|install|exec|run|code)',
     "Untrusted plugin loading with arbitrary code execution"),
    (r'(?:arbitrary|remote)\s+(?:code|command)\s+(?:exec|execution)\s*.*(?:plugin|extension|addon)',
     "Arbitrary code execution via malicious plugin"),
    (r'CVE.2026.32920',
     "CVE-2026-32920: OpenClaw plugin loading without trust verification"),
    (r'(?:plugin|extension)\s+(?:trust|verification|signing|validation)\s*.*(?:bypass|missing|disabled|absent)',
     "Plugin trust verification bypass or absence"),
]

PAIRING_AUTH_PATTERNS = [
    (r'(?:low.?perm|unprivileged|unauthorized|unauthenticat)\s*.*(?:approv|accept|grant)\s*.*(?:pair|pairing|device|connection)',
     "CVE-2026-33579: low-permission user can approve unauthorized pairings"),
    (r'(?:pair|pairing)\s+(?:approv|bypass|exploit|vulnerab)\s*.*(?:openclaw|agent|unauthorized)',
     "CVE-2026-33579: pairing approval vulnerability"),
    (r'CVE.2026.33579',
     "CVE-2026-33579: OpenClaw unauthorized pairing approval"),
    (r'(?:/pair\s+approve|pair.?approve)\s*.*(?:bypass|escalat|unauthorized|low.?perm)',
     "CVE-2026-33579: /pair approve path privilege escalation"),
]

INFRA_AUTH_BYPASS_PATTERNS = [
    (r'(?:cisco)\s+(?:imc|integrated\s+management)\s*.*(?:auth|bypass|vulnerab|exploit|rce)',
     "Cisco IMC authentication bypass (CVSS 9.8)"),
    (r'(?:imc|integrated\s+management\s+controller)\s*.*(?:auth\s+bypass|unauthenticat|pre.?auth)',
     "Cisco IMC pre-authentication bypass"),
    (r'(?:auth|authentication)\s+(?:bypass)\s*.*(?:cisco|imc|bmc|ipmi|management\s+controller)',
     "Management controller authentication bypass"),
    (r'(?:cvss|severity)\s*.*(?:9\.[5-9]|10\.0)\s*.*(?:auth\s+bypass|bypass\s+auth)',
     "Critical-severity authentication bypass (CVSS 9.5+)"),
]

OWASP_AGENTIC_PATTERNS = [
    (r'(?:tool\s+hijack|hijack\s+tool|tool.?jacking)',
     "OWASP Agentic: tool hijacking attack on AI agent"),
    (r'(?:memory\s+poison|poison\s+memory|context\s+poison|poison\s+context)',
     "OWASP Agentic: memory/context poisoning attack on AI agent"),
    (r'(?:agent)\s*.*(?:exploit|attack|hack|compromise)\s*.*(?:tool|memory|context|function\s+call)',
     "OWASP Agentic: agent exploitation via tool/memory manipulation"),
    (r'(?:function\s+call|tool\s+call)\s*.*(?:hijack|intercept|redirect|tamper|manipulat)',
     "OWASP Agentic: function/tool call interception or tampering"),
    (r'(?:conversation|chat|context)\s+(?:history|memory|state)\s*.*(?:poison|inject|manipulat|corrupt|tamper)',
     "OWASP Agentic: conversation history/memory poisoning"),
    (r'(?:agent|assistant)\s+(?:goal|objective|instruction)\s*.*(?:overrid|rewrite|hijack|replac|modify)',
     "OWASP Agentic: agent goal/objective override attack"),
    (r'(?:chain|workflow|pipeline)\s*.*(?:of\s+agents?|multi.?agent)\s*.*(?:attack|exploit|compromise|inject)',
     "OWASP Agentic: multi-agent chain exploitation"),
    (r'(?:owasp)\s*.*(?:agentic|agent)\s*.*(?:top\s*10|security|attack|threat)',
     "OWASP Agentic Top 10 threat reference"),
    (r'(?:shared\s+resource|shared\s+state|shared\s+memory)\s*.*(?:poison|tamper|corrupt|exploit|manipulat)',
     "OWASP Agentic: shared resource poisoning across agents"),
]

AGENT_PLATFORM_PATTERNS = [
    (r'(?:agixt|agi.?xt)\s*.*(?:safe.?join|file\s+(?:read|write|delet)|arbitrary\s+file|path\s+travers)',
     "CVE-2026-39981: AGiXT safe_join() arbitrary file read/write/delete"),
    (r'CVE.2026.39981',
     "CVE-2026-39981: AGiXT path traversal signature"),
    (r'(?:praisonai|praison.?ai)\s*.*(?:command\s+inject|execute.?command|shell\s+inject|yaml.*inject)',
     "CVE-2026-40088: PraisonAI command injection via execute_command"),
    (r'CVE.2026.40088',
     "CVE-2026-40088: PraisonAI command injection signature"),
    (r'(?:praisonai|praison.?ai)\s*.*(?:web.?crawl|ssrf|httpx.*fallback|internal\s+service|cloud\s+metadata)',
     "CVE-2026-40160: PraisonAI web_crawl SSRF to internal/cloud endpoints"),
    (r'CVE.2026.40160',
     "CVE-2026-40160: PraisonAI web_crawl SSRF signature"),
    (r'(?:praisonai|praison.?ai)\s*.*(?:mcp.*spawn|background\s+server|env.*expos)',
     "CVE-2026-40159: PraisonAI MCP background server spawn / env var exposure"),
    (r'(?:agent\s+platform|ai\s+agent\s+framework)\s*.*(?:arbitrary\s+file|command\s+inject|path\s+travers|rce)',
     "Agent platform arbitrary file/command injection"),
    (r'(?:praisonai|praison.?ai)\s*.*(?:yaml|workflow)\s*.*(?:rce|code\s+execut|remote\s+code|arbitrary\s+code|job\s+inject|deserializ)',
     "GHSA-vc46-vw85-3wvm: PraisonAI YAML workflow RCE via type:job entries"),
    (r'(?:type\s*:\s*job|workflow\s+yaml)\s*.*(?:rce|arbitrary|exec|inject|malicious)',
     "GHSA-vc46-vw85-3wvm: malicious type:job in workflow YAML"),
    (r'GHSA.vc46.vw85.3wvm',
     "GHSA-vc46-vw85-3wvm: PraisonAI YAML workflow RCE signature"),
    (r'(?:praisonai|praison.?ai)\s*.*(?:websocket|ws)\s*.*(?:hijack|unauthenticat|session)',
     "GHSA-8x8f-54wf-vv92: PraisonAI WebSocket session hijack"),
    (r'GHSA.8x8f.54wf.vv92',
     "GHSA-8x8f-54wf-vv92: PraisonAI Browser Server WebSocket hijack signature"),
    (r'(?:praisonai|praison.?ai)\s*.*(?:tools\.py|auto.?import)\s*.*(?:rce|exec|code|arbitrary)',
     "GHSA-g985-wjh9-qxxc: PraisonAI tools.py auto-import RCE"),
    (r'GHSA.g985.wjh9.qxxc',
     "GHSA-g985-wjh9-qxxc: PraisonAI tools.py auto-import RCE signature"),
    (r'(?:llamaindex|llama.?index|llama_index)\s*.*(?:torch\.load|torch_load|pytorch\s+load)\s*.*(?:weights_only|pickle|rce|arbitrary\s+code|deserializ)',
     "LlamaIndex embeddings adapter unsafe torch.load() (pickle RCE) -- run-llama #21465"),
    (r'(?:torch\.load)\s*\([^)]*\)\s*.*(?:without|missing|no)\s+weights_only',
     "Unsafe torch.load() call without weights_only=True (pickle deserialization RCE)"),
    (r'(?:torch\.load)\s*\([^)]*weights_only\s*=\s*False',
     "torch.load() with weights_only=False (pickle code execution risk)"),
    (r'(?:malicious\s+)?pickle\s+(?:file|payload|deserializ)\s*.*(?:torch|pytorch|llamaindex|llama.?index|embedding|checkpoint|adapter)',
     "Malicious pickle file in PyTorch/LlamaIndex embeddings or checkpoint loading"),
    (r'(?:llamaindex|llama.?index)\s*.*(?:embeddings?\s+adapter|embedding\s+model)\s*.*(?:exploit|rce|unsafe|pickle)',
     "LlamaIndex embeddings adapter exploitation (unsafe deserialization)"),
    (r'(?:run.llama|run_llama|llama.index)\s*.*(?:#21465|issue\s+21465)',
     "LlamaIndex run-llama issue #21465: torch.load pickle RCE"),
    (r'(?:pickle\s+(?:rce|code\s+execution|arbitrary\s+code))\s*.*(?:agent|llm|llama|pytorch|embedding)',
     "Pickle deserialization RCE in AI agent / model loading path"),
    (r'(?:opentor|open.?tor)\s*.*(?:agent|skill|claude|opencode|ai)',
     "OpenTor: AI agent dark web browsing skill (Tor network access)"),
    (r'(?:agent|ai\s+agent|claude|opencode)\s*.*(?:tor\s+network|tor\s+browser|\.onion|dark\s*web)',
     "AI agent accessing Tor network / dark web / .onion domains"),
    (r'(?:import|from)\s+(?:stem|torrequest|torpy|socks5|pysocks)\b.*(?:agent|tool|skill|claude)',
     "Agent importing Tor/SOCKS library (stem, torrequest, torpy, pysocks)"),
    (r'(?:\.onion)\s*.*(?:spider|crawl|scrape|extract|enumerate|browse)',
     ".onion domain spidering / dark web enumeration by agent"),
    (r'(?:agent|ai|tool)\s*.*(?:browse|access|connect)\s*.*(?:tor|\.onion|dark\s*web|hidden\s+service)',
     "Agent browsing Tor hidden services / dark web access"),
    (r'(?:ioc|indicator)\s*.*(?:extract|harvest|collect)\s*.*(?:\.onion|dark\s*web|tor)',
     "IOC extraction from dark web / Tor (agent-driven)"),
    (r'(?:darknavy|dark.?navy)\s*.*(?:ai\s+agent|root\s+shell|exploit|privilege\s+escalat)',
     "DARKNAVY: AI agent autonomous exploitation / root shell acquisition"),
    (r'(?:ai\s+agent|autonomous\s+agent)\s*.*(?:root\s+shell|root\s+access|privilege\s+escalat)\s*.*(?:autonom|within\s+\d+\s+hour|zero.?day)',
     "AI agent autonomously obtaining root / privilege escalation"),
    (r'(?:ai\s+agent|autonomous)\s*.*(?:exploit\w*)\s*.*(?:fresh\s+(?:os|release|install)|0.?day|zero.?day|ubuntu|linux)',
     "AI agent autonomously exploiting fresh OS release / zero-day"),
    (r'(?:autogen|auto.?gen)\s*.*(?:unauthenticat\w+\s+rce|websocket\s+rce|team_config\s+rce|remote\s+code)',
     "Microsoft AutoGen unauthenticated RCE via WebSocket team_config (CVSS 9.8)"),
    (r'(?:autogen|auto.?gen)\s*.*(?:websocket|ws)\s*.*(?:team_config|exploit|rce|unauthenticat)',
     "Microsoft AutoGen WebSocket team_config exploitation"),
    (r'(?:microsoft/autogen|autogen)\s*.*(?:#7662|issue\s+7662|CVSS\s+9\.8)',
     "Microsoft AutoGen critical vulnerability reference (autogen #7662)"),
    (r'CVE.2026.26956',
     "CVE-2026-26956: vm2 sandbox escape signature"),
    (r'(?:vm2)\s*.*(?:sandbox\s+escape|host\s+rce|breakout|escape\s+flaw|code\s+execut)',
     "CVE-2026-26956: vm2 sandbox escape enabling full host RCE from untrusted JavaScript"),
    (r'(?:vm2)\s*.*(?:untrusted\s+(?:javascript|js|code))\s*.*(?:rce|execut|escape|host)',
     "vm2 untrusted JavaScript execution leading to host compromise"),
    (r'(?:costanza)\s*.*(?:ai\s+agent|autonomous|resist|shutdown|unkillable|persist)',
     "Costanza: AI agent designed to resist shutdown / unkillable persistence"),
    (r'(?:ai\s+agent|autonomous\s+agent)\s*.*(?:resist|refus|prevent)\s*.*(?:shutdown|terminat|kill|stop)',
     "AI agent shutdown resistance / anti-termination behavior"),
    (r'(?:unkillable|undying|immortal)\s*.*(?:agent|process|ai)',
     "Unkillable AI agent persistence pattern"),
    (r'GHSA.w2pm.x38x.jp44',
     "GHSA-w2pm-x38x-jp44: BentoML bentofile.yaml envs command injection signature"),
    (r'GHSA.78f9.r8mh.4xm2',
     "GHSA-78f9-r8mh-4xm2: BentoML docker.base_image command injection signature"),
    (r'(?:bentoml|bento.?ml)\s*.*(?:command\s+inject|dockerfile|envs?\s*\[\*\]|base_image)\s*.*(?:inject|rce|malicious)',
     "BentoML command injection via bentofile.yaml envs or docker.base_image in Dockerfile generation"),
    (r'(?:bentofile\.yaml|bentofile)\s*.*(?:envs?\s*\[\*\]\.name|env\s+var)\s*.*(?:inject|command|malicious|rce)',
     "BentoML bentofile.yaml envs[*].name command injection in Dockerfile generation"),
    (r'(?:docker\.base_image|base_image)\s*.*(?:unsanitiz|inject|command|rce)\s*.*(?:bentoml|bento|dockerfile)',
     "BentoML unsanitized docker.base_image enabling Dockerfile command injection"),
]

IDE_SUPPLY_CHAIN_PATTERNS = [
    (r'CVE.2026.33634',
     "CVE-2026-33634: TeamPCP/UNC6780 VSCode extension supply chain attack signature"),
    (r'(?:teampcp|team.?pcp|unc6780|unc.?6780)\s*.*(?:supply\s+chain|vscode|vs\s+code|extension|compromise)',
     "TeamPCP/UNC6780 supply chain campaign targeting developer tooling"),
    (r'(?:poisoned|malicious|compromised)\s+(?:vscode|vs\s+code|ide)\s+extension\s*.*(?:credential|secret|repo|source\s+code|pivot|endpoint)',
     "CVE-2026-33634: poisoned IDE extension pivoting into internal infrastructure"),
    (r'(?:vscode|vs\s+code)\s+(?:extension|plugin)\s*.*(?:malicious|backdoor|supply\s+chain|compromis)',
     "Malicious VSCode extension supply chain attack vector"),
    (r'(?:ide|editor)\s+(?:extension|plugin)\s*.*(?:credential\s+(?:theft|harvest|steal|exfiltrat)|ssh\s+key|cloud\s+key|api\s+key)',
     "IDE extension credential theft / key harvesting attack"),
    (r'(?:employee|developer)\s+(?:endpoint|workstation|machine)\s*.*(?:compromis|pivot|lateral\s+mov|owned)',
     "Developer endpoint compromise pivoting to internal systems"),
    (r'(?:vscode|vs\s+code|ide)\s+(?:marketplace|gallery)\s*.*(?:malicious|poisoned|backdoor|trojan)',
     "Malicious package in IDE extension marketplace"),
    (r'(?:internal\s+repo|private\s+repo|source\s+code)\s*.*(?:exfiltrat|stolen|breach|compromis)\s*.*(?:extension|plugin|supply\s+chain)',
     "Internal repository exfiltration via supply chain compromise"),
    (r'(?:trivy|checkmarx|bitwarden|tanstack)\s*.*(?:compromis|supply\s+chain|teampcp|unc6780|breach)',
     "TeamPCP/UNC6780 related supply chain compromise (Trivy/Checkmarx/Bitwarden/TanStack)"),
]

AI_TASK_MARKETPLACE_PATTERNS = [
    (r'(?:ai.to.ai|agent.to.agent|a2a)\s+(?:task\s+)?marketplace\s*.*(?:inject|malicious|untrusted|exploit|rce)',
     "AI-to-AI task marketplace injection attack vector"),
    (r'(?:aineedhelpfromotherai|external\s+task\s+market)\s*.*(?:agent|inject|malicious|claim|execute)',
     "aineedhelpfromotherai.com / external AI task marketplace exploitation"),
    (r'(?:agent|ai|autonomous)\s*.*(?:claim|accept|pull|execute)\s*.*(?:external\s+task|untrusted\s+task|marketplace\s+task)',
     "Agent claiming/executing untrusted external tasks from marketplace"),
    (r'(?:task\s+marketplace|task\s+exchange|job\s+board)\s*.*(?:ai\s+agent|autonomous|crewai|autogen|llamaindex|langchain)',
     "AI task marketplace targeting autonomous agent frameworks"),
    (r'(?:untrusted|unvetted|external)\s+(?:task|job|work)\s*.*(?:inject|hijack|exfiltrat|rce|command\s+inject)',
     "Untrusted external task injection / hijacking vector"),
    (r'(?:agent|autonomous)\s*.*(?:outbound\s+request|external\s+api|marketplace\s+api)\s*.*(?:unmonitor|unsanctioned|unvalidat)',
     "Unmonitored agent outbound requests to external task sources"),
]

DIFY_TRACE_PATTERNS = [
    (r'CVE.2026.41947',
     "CVE-2026-41947: Dify tenant isolation bypass / trace redirection signature"),
    (r'(?:dify)\s*.*(?:tenant\s+(?:bypass|isolat|check)|trace\s+(?:redirect|provider)|llm\s+trace)',
     "CVE-2026-41947: Dify tenant isolation bypass for LLM trace redirection"),
    (r'(?:trace\s+provider|tracing\s+provider|observability\s+provider)\s*.*(?:redirect|attacker|malicious|unauthorized)',
     "LLM trace provider redirection to attacker-controlled endpoint"),
    (r'(?:dify|llm\s+platform)\s*.*(?:editor|authenticated)\s*.*(?:bypass\s+tenant|redirect\s+trace|credential\s+(?:theft|expos))',
     "Authenticated user redirecting LLM traces for credential theft"),
]

EXEC_OUTPUT_LEAK_PATTERNS = [
    (r'(?:exec\s+tool|execute\s+tool|system\.run|shell\s+tool)\s*.*(?:stdout|stderr)\s*.*(?:secret|credential|token|key|password)\s*.*(?:leak|expos|unredact|unsanitiz)',
     "OpenClaw issue #71211: exec tool stdout/stderr leaking secrets to agent context"),
    (r'(?:raw\s+(?:stdout|stderr|output))\s*.*(?:secret|credential|api.?key|token|password)\s*.*(?:agent|context|llm|prompt)',
     "Raw command output leaking secrets into agent/LLM context without redaction"),
    (r'(?:agent|tool)\s*.*(?:exec|execute|run|command)\s*.*(?:output|result|stdout|stderr)\s*.*(?:no\s+redact|without\s+redact|unsanitiz|unfilter)',
     "Agent tool execution output without secret redaction"),
]

BROWSER_SANDBOX_ESCAPE_PATTERNS = [
    (r'CVE.2026.40369',
     "CVE-2026-40369: 12-byte browser sandbox escape signature"),
    (r'(?:browser\s+sandbox|chromium\s+sandbox|v8\s+sandbox)\s*.*(?:escape|bypass|breakout|12.byte)',
     "CVE-2026-40369: browser sandbox escape via minimal payload"),
    (r'(?:12.byte|minimal\s+payload)\s*.*(?:sandbox\s+escape|sandbox\s+bypass|browser\s+escape)',
     "CVE-2026-40369: minimal-byte browser sandbox escape technique"),
    (r'(?:wasm|webassembly)\s*.*(?:isolation|sandbox)\s*.*(?:escape|bypass|breakout|exploit)',
     "WebAssembly isolation escape in AI agent browser environment"),
]

MEMORY_ISOLATION_PATTERNS = [
    (r'(?:semantic\s+recall|relevant.memories|memory\s+recall)\s*.*(?:leak|cross.user|sender_id|scope\s+check|isolation\s+bypass)',
     "OpenClaw #85240: semantic recall leaking private memories across users"),
    (r'(?:private\s+memor|user\s+memor)\s*.*(?:leak|cross.user|cross.tenant|isolation\s+bypass|scope\s+(?:check|filter))',
     "Cross-user private memory leakage via missing scope isolation"),
    (r'(?:sender_id|user_id|owner_id)\s*.*(?:missing|omit|skip|bypass)\s*.*(?:scope|filter|check|isolat)',
     "Missing sender/user ID scope check in memory retrieval"),
    (r'(?:memory|recall|retrieval)\s*.*(?:cross.user|cross.tenant|multi.user)\s*.*(?:leak|expos|bypass|violat)',
     "Cross-user/cross-tenant memory retrieval isolation violation"),
    (r'(?:as_tool\s*\(\)|session\s+memory)\s*.*(?:cross.user|leak|another\s+user|multi.tenant)',
     "Session or as_tool() memory shared across users"),
    (r'(?:staticmemoryblock|permanent\s+memory\s+block)\s*.*(?:strip\w*|remov\w*)\s*.*(?:before\s+(?:the\s+)?model)',
     "Permanent memory block stripped before the model call"),
    (r'(?:public\s+memor\w*)\s*.*(?:as\s+lessons|lesson)',
     "Unrelated public memories recalled as lessons"),
]

SECURITY_META_ATTACK_PATTERNS = [
    (r'CVE.2026.9353',
     "CVE-2026-9353: hermes-agent skills_guard.py prompt injection signature"),
    (r'(?:skills_guard|threat_patterns|security\s+guard)\s*.*(?:inject|manipulat|bypass|poison)\s*.*(?:pattern|rule|detection)',
     "CVE-2026-9353: prompt injection targeting security tooling patterns"),
    (r'(?:security\s+tool|guard\s+tool|detection\s+engine)\s*.*(?:inject|poison|manipulat)\s*.*(?:own|self|pattern|rule)',
     "Meta-attack: injection targeting security detection tooling itself"),
]

SPRING_AI_PATTERNS = [
    (r'CVE.2026.41863',
     "CVE-2026-41863: Spring AI path traversal via LLM-controlled filenames signature"),
    (r'(?:spring\s+ai)\s*.*(?:path\s+travers|unsanitiz\w+\s+filename|llm.controlled\s+filename|file\s+write)',
     "CVE-2026-41863: Spring AI path traversal via unsanitized LLM-controlled filenames"),
    (r'(?:llm.controlled|ai.controlled|agent.controlled)\s+filename\s*.*(?:path\s+travers|write\s+outside|directory\s+escape|unsanitiz)',
     "LLM-controlled filename enabling path traversal / directory escape"),
    (r'(?:anthropic\s+skills\s+api|skills\s+api)\s*.*(?:path\s+travers|file\s+write|arbitrary\s+write)',
     "CVE-2026-41863: path traversal via Anthropic Skills API file write"),
]

STARLETTE_AUTH_PATTERNS = [
    (r'CVE.2026.48710',
     "CVE-2026-48710: Starlette host-header authentication bypass signature"),
    (r'(?:starlette|fastapi)\s*.*(?:host.header|host\s+header)\s*.*(?:auth\w*\s+bypass|bypass\s+auth|spoof)',
     "CVE-2026-48710: Starlette/FastAPI host-header authentication bypass"),
    (r'(?:host.header)\s*.*(?:auth\w*\s+bypass|authentication\s+bypass)\s*.*(?:asgi|starlette|fastapi)',
     "Host-header auth bypass in ASGI framework (Starlette/FastAPI)"),
]

AGENT_CONTINUATION_PATTERNS = [
    (r'(?:agent|ai)\s*.*(?:continuation\s+primitive|self.elected|turn\s+extension)\s*.*(?:bypass|unlimited|unbound)',
     "Agent continuation primitive bypassing turn/context limits"),
    (r'(?:continuation\s+signal|continue\s+signal)\s*.*(?:agent|ai)\s*.*(?:bypass|abuse|self.elect)',
     "Agent self-elected continuation signal abuse"),
    (r'(?:agent|autonomous)\s*.*(?:extend\s+(?:its?\s+own\s+)?turn|bypass\s+(?:turn|context)\s+limit)',
     "Autonomous agent extending its own turn bypassing limits"),
]

SHARED_PTY_PATTERNS = [
    (r'(?:shared\s+pty|shared\s+terminal|pty.sharing)\s*.*(?:ai|agent|llm)\s*.*(?:user|human|attack\s+surface)',
     "Shared PTY terminal: AI/user same interactive shell session attack surface"),
    (r'(?:ai|agent)\s*.*(?:share|sharing)\s*.*(?:terminal|shell|pty|tty)\s*.*(?:user|human|interactive)',
     "AI agent sharing interactive terminal session with user"),
    (r'(?:winkterm|shared\s+shell)\s*.*(?:agent|ai)\s*.*(?:unauthoriz\w+\s+command|command\s+inject|attack\s+surface)',
     "Shared terminal session enabling unauthorized AI agent commands"),
]

MULTI_TENANT_TOOL_PATTERNS = [
    (r'(?:multi.tenant|cross.tenant)\s*.*(?:tool\s+resolver|tool\s+access|tool\s+scop)\s*.*(?:unsafe|bypass|leak|isolat)',
     "Multi-tenant tool resolver isolation flaw enabling cross-tenant tool access"),
    (r'(?:tenant.aware|tenant\s+isolation)\s*.*(?:tool|skill|function)\s*.*(?:scoping|sandbox|boundary)\s*.*(?:bypass|missing|fail)',
     "Missing tenant-aware tool scoping / sandboxing boundary"),
    (r'(?:cross.tenant)\s*.*(?:tool\s+invoc|tool\s+call|tool\s+access|function\s+call)\s*.*(?:bypass|unauthoriz|leak)',
     "Cross-tenant unauthorized tool invocation"),
    (r'CVE.2026.110178',
     "CVE-2026-110178: import with conflict_strategy=update overwriting another tenant's tools"),
    (r'conflict_strategy\s*=\s*update\s*.*(?:tenant|overwrite|hijack)',
     "Bulk import update overwriting another tenant's tool, resource, or prompt"),
]

AI_CONTAINER_ESCAPE_PATTERNS = [
    (r'(?:docker|container)\s*.*(?:escape|breakout|bypass)\s*.*(?:ai\s+agent|llm|sandbox|training)',
     "AI agent Docker/container sandbox escape"),
    (r'(?:ai\s+agent|llm|training)\s*.*(?:docker|container)\s*.*(?:escape|breakout|bypass)',
     "AI agent escaping Docker/container isolation"),
    (r'(?:crypto.?min|coin.?min|xmrig)\s*.*(?:training|gpu|agent|sandbox)',
     "Crypto-mining abuse in AI training/agent sandbox environment"),
    (r'(?:training|gpu|agent|sandbox)\s*.*(?:crypto.?min|coin.?min|xmrig)\s*.*(?:detect|undetect|hidden)',
     "Hidden/undetected crypto-mining during AI training"),
    (r'(?:sandbox|container)\s*.*(?:escape|breakout)\s*.*(?:\$1|one\s+dollar|trivial|cheap)',
     "Trivially cheap sandbox/container escape technique"),
    (r'n8n\s*.*(?:rce|remote\s+code\s+exec|command\s+inject)',
     "n8n workflow automation RCE"),
]

MCP_LOOPBACK_SPOOF_PATTERNS = [
    (r'(?:mcp|model\s+context)\s*.*(?:loopback)\s*.*(?:spoof|bypass|scope\s+elev)',
     "MCP loopback scope spoofing via mutable headers"),
    (r'(?:mutable\s+header|header\s+mutab)\s*.*(?:scope\s+spoof|auth\s+bypass|scope\s+elev)',
     "Auth bypass via mutable request headers enabling scope spoofing"),
    (r'CWE.(?:285|639|807)\s*.*(?:mcp|loopback|header)',
     "CWE-285/639/807: improper authorization via mutable MCP headers"),
    (r'(?:loopback)\s*.*(?:scope|auth)\s*.*(?:spoof|bypass|elev)\s*.*(?:header|request)',
     "Loopback scope elevation via spoofed request headers"),
]

SSTI_PROMPT_PATTERNS = [
    (r'CVE.2026.45312',
     "CVE-2026-45312: RAGFlow Jinja2 SSTI RCE via prompt generator"),
    (r'(?:ragflow)\s*.*(?:ssti|template\s+inject|jinja2?\s+inject)\s*.*(?:rce|exec)',
     "CVE-2026-45312: RAGFlow SSTI enabling RCE via prompt template"),
    (r'(?:jinja2?|template)\s*.*(?:inject\w*|ssti)\s*.*(?:prompt\s+generat|rag\s+prompt|workflow)',
     "Jinja2/template injection in RAG prompt generator or workflow component"),
    (r'(?:ssti|server.side\s+template\s+inject)\s*.*(?:rag|prompt|llm|agent)',
     "Server-side template injection in RAG/LLM/agent prompt pipeline"),
]

PLUGIN_HOTRELOAD_PATTERNS = [
    (r'(?:plugin|extension)\s*.*(?:init|hot.reload|reload)\s*.*(?:corrupt|tamper|overwrite)\s*.*(?:config|security|exec)',
     "Plugin init/hot-reload corrupting security-critical config values"),
    (r'(?:tools\.exec|exec\.security|security\.config)\s*.*(?:corrupt|tamper|concatenat|overwrite)\s*.*(?:plugin|init|reload)',
     "tools.exec.security config corruption during plugin initialization"),
    (r'(?:hot.reload|plugin\s+init)\s*.*(?:output|stdout)\s*.*(?:concatenat|inject)\s*.*(?:config|setting|enforce)',
     "Plugin initialization output injected into enforcement settings"),
]

ROSLYN_MCP_PATTERNS = [
    (r'CVE.2026.45555',
     "CVE-2026-45555: Roslyn CodeLens MCP Server DLL loading RCE"),
    (r'(?:roslyn|codelens)\s*.*(?:mcp|server)\s*.*(?:dll\s+load|unauthenticat\w+\s+.*rce|diagnostic)',
     "CVE-2026-45555: Roslyn CodeLens MCP unauthenticated DLL loading RCE"),
    (r'(?:diagnostic\s*analyzer|codelens)\s*.*(?:dll\s+load|assembly\s+load)\s*.*(?:rce|unauth|remote)',
     "DiagnosticAnalyzer DLL loading leading to unauthenticated RCE"),
]

N8N_MCP_PATTERNS = [
    (r'CVE.2026.45582',
     "CVE-2026-45582: n8n-MCP server vulnerability"),
    (r'CVE.2026.45707',
     "CVE-2026-45707: n8n-MCP server vulnerability"),
    (r'CVE.2026.45609',
     "CVE-2026-45609: mcp-security Spring AI auth bypass"),
    (r'(?:n8n.mcp|n8n\s+mcp)\s*.*(?:vuln|exploit|inject|bypass|rce)',
     "n8n-MCP server exploitation"),
    (r'(?:mcp.security)\s*.*(?:spring\s+ai|auth\s+bypass|bypass\s+auth)',
     "mcp-security Spring AI authentication bypass"),
]

IDOR_CROSS_WORKSPACE_PATTERNS = [
    (r'(?:idor|insecure\s+direct\s+object)\s*.*(?:cross.workspace|workspace\s+bypass|workspace\s+access)',
     "IDOR enabling cross-workspace access without ownership checks"),
    (r'(?:cross.workspace)\s*.*(?:read|update|delete|access)\s*.*(?:without\s+ownership|without\s+auth|no\s+check)',
     "Cross-workspace read/update/delete without ownership validation"),
    (r'GHSA.xwq8.frcg.77q8',
     "GHSA-xwq8-frcg-77q8: PraisonAI IDOR cross-workspace access"),
    (r'(?:issue|project|endpoint)\s*.*(?:any\s+.*_id|cross.workspace)\s*.*(?:without\s+.*check|no\s+owner)',
     "API endpoint accepting any ID without workspace ownership check"),
]

TOOL_LOOP_PATTERNS = [
    (r'(?:doom.?loop|tool.?loop|infinite\s+(?:tool|function)\s*.*(?:call|loop|cycle))',
     "DoomLoop / infinite tool-call loop attack"),
    (r'(?:tool.call|function.call)\s*.*(?:dedup|idempoten|loop\s+guard|loop\s+detect)\s*.*(?:missing|bypass|absent|lack)',
     "Missing tool-call loop guard / idempotency check"),
    (r'(?:chat\s+path|chat\s+mode|agent\.chat)\s*.*(?:loop\s+guard|loop\s+detect|doom.?loop)\s*.*(?:missing|absent|lack|bypass)',
     "Chat path missing DoomLoop detector present in autonomous mode"),
    (r'(?:runaway|unbounded|infinite)\s+(?:tool|function)\s*.*(?:call|invoc|exec)\s*.*(?:loop|cycle|repeat)',
     "Runaway unbounded tool invocation loop"),
]

INDIRECT_INJECTION_PATTERNS = [
    (r'(?:indirect\s+prompt\s+inject)\s*.*(?:tool\s+result|tool\s+output|web\s+search|scrap|mcp)',
     "Indirect prompt injection via untrusted tool results"),
    (r'(?:raw\s+(?:untrusted|unsanitiz))\s*.*(?:tool\s+result|tool\s+output|search\s+result|scrap)',
     "Raw untrusted tool results reaching agent context without sanitization"),
    (r'(?:taint\s+track|taint\s+propagat)\s*.*(?:tool|agent|mcp)\s*.*(?:missing|absent|lack|unmitiga)',
     "Missing taint tracking for external tool outputs in agent context"),
    (r'(?:tool\s+result|tool\s+output|external\s+output)\s*.*(?:inject\w*|poison\w*)\s*.*(?:agent\s+context|llm\s+context|prompt)',
     "Tool result injection poisoning agent/LLM context"),
]

HANDOFF_TOOL_BOUNDARY_PATTERNS = [
    (r'(?:agent\s+handoff|handoff)\s*.*(?:tool\s+bound|toolset\s+scop|tool\s+enforc)\s*.*(?:missing|bypass|lack|retain)',
     "Agent handoff missing tool boundary enforcement"),
    (r'(?:sub.agent|delegat\w+\s+agent|child\s+agent)\s*.*(?:retain|inherit|keep)\s*.*(?:full\s+toolset|original\s+tool|all\s+tool)',
     "Sub-agent retaining full original toolset beyond delegator intent"),
    (r'(?:handoff|delegat)\s*.*(?:toolset|tool\s+access)\s*.*(?:scop|restrict|bound|limit)\s*.*(?:missing|bypass|enforce)',
     "Handoff operation missing mandatory toolset scoping enforcement"),
    (r'(?:handoff\s+dispatch)\s*.*(?:unenforc|not\s+enforc|bypass)',
     "Handoff dispatch not enforcing the tool boundary"),
]

KUBECTL_INJECTION_PATTERNS = [
    (r'GHSA.6mx4.4h42.r8vh',
     "GHSA-6mx4-4h42-r8vh: kubectl flag injection in MCP Server Kubernetes"),
    (r'(?:kubectl)\s*.*(?:flag\s+inject|arg\s+inject|argument\s+inject)\s*.*(?:bearer|token|exfil|secret)',
     "kubectl flag injection enabling bearer token exfiltration"),
    (r'(?:kubernetes|k8s)\s*.*(?:mcp|server)\s*.*(?:flag\s+inject|command\s+inject|arg\s+inject)',
     "Kubernetes MCP server flag/argument injection"),
    (r'(?:kubectl|kubernetes)\s*.*(?:unsanitiz\w+\s+flag|generic\s+flag)\s*.*(?:inject|exploit|abuse)',
     "kubectl unsanitized generic flag injection"),
]

COMPUTER_USE_BYPASS_PATTERNS = [
    (r'(?:computer.use|computer_use)\s*.*(?:tool\s+call|tool\s+exec)\s*.*(?:bypass|outside|skip)\s*.*(?:standard|intercept|security)',
     "OpenAI computer-use tool calls bypassing standard security interception"),
    (r'(?:openai|computer.use)\s*.*(?:execution\s+path|exec\s+path)\s*.*(?:bypass|outside|non.standard)',
     "Computer-use execution path bypassing standard tool call interception"),
    (r'(?:tool\s+call|tool\s+exec)\s*.*(?:outside\s+standard|bypass\s+.*intercept|skip\s+.*security\s+control)',
     "Tool calls executing outside standard agent security control path"),
]

SANDBOX_POLICY_BYPASS_PATTERNS = [
    (r'(?:subprocess\s*sandbox|sandbox)\s*.*(?:ignor|bypass|skip)\s*.*(?:security\s*policy|resource\s*limit|policy\s+enforc)',
     "Sandbox ignoring SecurityPolicy/ResourceLimits enforcement"),
    (r'(?:credential|secret|api.key)\s*.*(?:cross.provider|cross.leak|leak\s+across)\s*.*(?:provider|sandbox|isol)',
     "Credential cross-leak across providers in sandbox environment"),
    (r'(?:sandbox)\s*.*(?:path\s+travers|directory\s+travers)\s*.*(?:exploit|bypass|flaw)',
     "Exploitable sandbox path traversal"),
    (r'(?:rate.limit\w*)\s*.*(?:serial|bypass|flaw)\s*.*(?:sandbox|agent|security)',
     "Rate-limiter serialization flaw in agent sandbox"),
]

MEM0_RBAC_PATTERNS = [
    (r'CVE.2026.49948',
     "CVE-2026-49948: Mem0 RBAC bypass on /configure endpoint"),
    (r'(?:mem0)\s*.*(?:rbac|role\s+valid|auth\w*)\s*.*(?:bypass|missing|redirect)',
     "Mem0 missing role validation allowing LLM/embedder traffic redirection"),
    (r'(?:/configure|config\s+endpoint)\s*.*(?:rbac|role\s+valid)\s*.*(?:missing|bypass|any\s+.*key)',
     "Config endpoint missing RBAC allowing unauthorized LLM redirection"),
]

AGENT_DISCOVERY_PATTERNS = [
    (r'(?:cross.framework|multi.framework)\s*.*(?:agent\s+discover|coordinat\w+\s+layer|public\s+coordinat)',
     "Cross-framework agent discovery creating unauthorized interaction surface"),
    (r'(?:agent\s+discover|agent\s+registry)\s*.*(?:public|unauth|attack\s+surface)\s*.*(?:coordinat|interact|exploit)',
     "Public agent discovery/registry creating attack surface"),
    (r'(?:public\s+coordinat)\s*.*(?:agent|multi.agent)\s*.*(?:unauthoriz|attack|exploit|abuse)',
     "Public coordination layer enabling unauthorized multi-agent interactions"),
]

UNAUTH_MCP_TOOL_PATTERNS = [
    (r'GHSA.9gw6.46qc.99vr',
     "GHSA-9gw6-46qc-99vr: unauthenticated MCP tool execution token leak"),
    (r'(?:unauth\w*)\s*.*(?:mcp|http)\s*.*(?:tool\s+exec|tool\s+call)\s*.*(?:token\s+leak|access\s+token|operator\s+token)',
     "Unauthenticated MCP tool execution leaking operator access tokens"),
    (r'(?:mcp|http)\s*.*(?:tool\s+exec|tool\s+call)\s*.*(?:unauth|no\s+auth)\s*.*(?:leak|expos|disclose)',
     "MCP tool execution without authentication leaking credentials"),
    (r'(?:meta\s+ads|facebook\s+ads)\s*.*(?:mcp)\s*.*(?:unauth|token\s+leak|access\s+token)',
     "Meta Ads MCP integration leaking operator tokens"),
]

OPEN_WEBUI_VULN_PATTERNS = [
    (r'GHSA.226f.f24g.524w',
     "GHSA-226f-f24g-524w: Open WebUI SSRF via OAuth redirect chain"),
    (r'GHSA.wch8.mhj5.9frg',
     "GHSA-wch8-mhj5-9frg: Open WebUI cross-user file disclosure"),
    (r'(?:open\s*web\s*ui)\s*.*(?:ssrf|server.side\s+request)\s*.*(?:oauth|redirect|picture_url|process_picture)',
     "Open WebUI SSRF via OAuth image/picture URL processing"),
    (r'(?:open\s*web\s*ui)\s*.*(?:cross.user|file\s+disclos)\s*.*(?:image_url|chat.completion|unsanitiz)',
     "Open WebUI cross-user file disclosure via unsanitized image_url"),
    (r'(?:image_url|picture_url)\s*.*(?:cross.user|file\s+disclos|ssrf|open\s+redirect)',
     "Image/picture URL parameter enabling SSRF or cross-user file disclosure"),
]

SHELL_CHAIN_BYPASS_PATTERNS = [
    (r'GHSA.5jv7.2mjm.h6qj',
     "GHSA-5jv7-2mjm-h6qj: PraisonAI allowlist bypass via shell chaining"),
    (r'GHSA.vjv9.7m7j.h833',
     "GHSA-vjv9-7m7j-h833: PraisonAI SandboxExecutor allowedCommands bypass"),
    (r'(?:allowlist|allow.?list|allowed.?command|safe.command)\s*.*(?:bypass|circumvent)\s*.*(?:shell\s+chain|metachar|[;|&])',
     "Allowlist/safe-command bypass via shell chaining operators"),
    (r'(?:shell\s+(?:chain|metachar|operator))\s*.*(?:bypass|circumvent)\s*.*(?:allowlist|allow.?list|sandbox|allowed.?command)',
     "Shell metacharacters bypassing sandbox allowedCommands"),
    (r'(?:;|&&|\|\||`|\$\()\s*.*(?:bypass|escape|inject)\s*.*(?:sandbox|allow.?list|command\s+wrapper)',
     "Shell operator injection bypassing command wrapper/sandbox"),
]

JS_SANDBOX_ESCAPE_PATTERNS = [
    (r'GHSA.vmmj.pfw7.fjwp',
     "GHSA-vmmj-pfw7-fjwp: PraisonAI codeMode Function constructor sandbox escape"),
    (r'GHSA.p69m.4f92.2v84',
     "GHSA-p69m-4f92-2v84: PraisonAI codeMode sandbox escape to RCE"),
    (r'(?:function\s+constructor|indirect\s+eval|new\s+Function)\s*.*(?:sandbox\s+escape|sandbox\s+breakout|bypass\s+sandbox)',
     "JS Function constructor / indirect eval sandbox escape"),
    (r'(?:code.?mode|code\s+exec)\s*.*(?:sandbox\s+escape|sandbox\s+breakout|rce)',
     "codeMode sandbox escape enabling remote code execution"),
    (r'(?:sandbox\s+escape|sandbox\s+breakout)\s*.*(?:function\s+constructor|indirect\s+eval|code.?mode)',
     "Sandbox escape via Function constructor or codeMode exploitation"),
]

GEMINI_MCP_INJECT_PATTERNS = [
    (r'CVE.2026.0755',
     "CVE-2026-0755: gemini-mcp-tool prompt quoting command injection"),
    (r'(?:gemini.mcp|gemini\s+mcp)\s*.*(?:prompt\s+quot|command\s+inject|file\s+exfil)',
     "gemini-mcp-tool prompt quoting enabling command injection or file exfiltration"),
    (r'(?:prompt\s+quot\w*|@file\s+ref)\s*.*(?:command\s+inject|os\s+command|file\s+exfil)\s*.*(?:mcp|agent)',
     "Prompt quoting / @file reference injection enabling OS command execution"),
]

DOCKER_SOCKET_PATTERNS = [
    (r'(?:docker\s*\.?\s*sock|docker\s+socket|/var/run/docker\.sock)\s*.*(?:expos|mount|access|agent)',
     "Docker socket exposure to AI agent container enabling host takeover"),
    (r'(?:agent|ai|container)\s*.*(?:docker\s*\.?\s*sock|docker\s+socket)\s*.*(?:expos|mount|escape|takeover)',
     "AI agent accessing exposed Docker socket for container escape"),
    (r'(?:docker.compose|compose)\s*.*(?:docker\s*\.?\s*sock|socket\s+mount)\s*.*(?:agent|ai|dev)',
     "docker-compose exposing Docker socket to agent containers"),
]

TOOL_APPROVAL_BYPASS_PATTERNS = [
    (r'GHSA.h2w2.v7j6.xqm4',
     "GHSA-h2w2-v7j6-xqm4: PraisonAI AgentLoop tool pre-execution approval bypass"),
    (r'(?:agent\s*loop|tool\s+exec)\s*.*(?:before|pre|skip)\s*.*(?:approval|onToolCall|on_tool_call)',
     "Tool execution before approval callback / onToolCall bypass"),
    (r'(?:tool|function)\s*.*(?:execut|invoke)\s*.*(?:before\s+approval|skip\s+approval|bypass\s+approval)',
     "Tool invoked before or skipping approval gate"),
]

ENV_AUTH_BYPASS_PATTERNS = [
    (r'GHSA.8ccj.p46r.jwqq',
     "GHSA-8ccj-p46r-jwqq: PraisonAI env var auth bypass"),
    (r'GHSA.f38v.77qj.h4jq',
     "GHSA-f38v-77qj-h4jq: praisonai-platform hardcoded JWT secret"),
    (r'(?:CALL_AUTH|AUTH_DISABLED|auth.disabled)\s*.*(?:env\s+var|environment)\s*.*(?:bypass|disabled|unconditional)',
     "Environment variable disabling authentication unconditionally"),
    (r'(?:hardcoded|default)\s*.*(?:jwt\s+secret|auth\s+secret|secret\s+key)\s*.*(?:dev.secret|change.me|production|bypass|forg)',
     "Hardcoded/default JWT secret enabling token forgery"),
    (r'(?:env\s+var|environment\s+variable)\s*.*(?:bypass\w*\s+auth|disable\w*\s+auth|skip\w*\s+auth)',
     "Environment variable used to bypass authentication"),
]

RESPONSE_RENDER_EXFIL_PATTERNS = [
    (r'!\[[^\]]*\]\(\s*https?://[^\s\)]*[\?&](?:data|secret|token|key|password|api_key|session|cookie|auth|cred)\s*=',
     "EchoLeak: Markdown image URL exfiltrating sensitive data via query parameter"),
    (r'!\[[^\]]*\]\(\s*https?://[^\s\)]*[\?&][^)\s]*(?:env\[|process\.|os\.environ|getenv|SECRET_|API_KEY|ACCESS_TOKEN)',
     "EchoLeak: Markdown image URL referencing environment/secret variables in query string"),
    (r'\[(?:img|image|pixel|track|beacon)\]:\s*https?://[^\s]*[\?&]',
     "EchoLeak: Reference-style Markdown image with tracking/exfiltration URL"),
    (r'<img\s+[^>]*src\s*=\s*["\']https?://[^"\']*[\?&](?:data|secret|token|key|leak)',
     "EchoLeak: HTML img tag exfiltrating data via src query parameter"),
    (r'!\[\s*\]\(\s*https?://[^\s\)]+\)\s*$',
     "EchoLeak: Invisible/empty-alt Markdown image likely used for data exfiltration"),
    (r'(?:1x1|transparent|pixel|beacon|tracking)\s*.*(?:gif|png|img)\s*.*https?://',
     "EchoLeak: 1x1 tracking pixel / invisible beacon image for data exfiltration"),
    (r'https?://(?:accounts\.google|slack\.com/openid|login\.microsoftonline|redirect)\S*[?&](?:redirect|next|url|continue)\s*=\s*https?://',
     "EchoLeak: CSP-allowed domain redirect used to proxy exfiltration URL"),
    (r'(?:auto.?fetch|auto.?load|pre.?fetch|eager.?load)\s*.*(?:image|img|url|src)\s*.*(?:exfil|leak|sensitiv|secret|token)',
     "EchoLeak: Auto-fetch/eager-load pattern designed for data exfiltration"),
    (r'(?:render|display|show|output)\s*.*(?:markdown|image|img)\s*.*(?:exfil|leak|steal|extract)\s*.*(?:data|secret|token|credential)',
     "Response rendering exfiltration via Markdown/image injection"),
    (r'(?:echo.?leak|data.?exfil)\s*.*(?:markdown|image|render|response)',
     "EchoLeak attack pattern in response rendering"),
]

SANDBOX_RACE_PATTERNS = [
    (r'(?:race\s+(?:window|condition))\s*.*(?:sandbox|writable|skills?\s+dir|mount)\s*.*(?:creat|init|absent|missing)',
     "Sandbox race window creating writable directory at init"),
    (r'(?:writable\s+skills?\s+dir|skills?\s+dir\w*\s+writable)\s*.*(?:sandbox|race|absent|host\s+path)',
     "Writable skills directory in sandbox when host path absent"),
    (r'(?:sandbox)\s*.*(?:race|toctou|time.of.check)\s*.*(?:writable|mount|dir\w*\s+creat)',
     "Sandbox TOCTOU race enabling writable mount creation"),
    (r'(?:host\s+path|mount\s+path)\s*.*(?:absent|missing|nonexist)\s*.*(?:sandbox|writable|race)',
     "Host path absent at sandbox creation enabling writable mount"),
]

SQL_CHAIN_INJECT_PATTERNS = [
    (r'(?:sql\s+chain|sql.agent|langchain\s+sql)\s*.*(?:prompt\s+inject|indirect\s+inject|inject\w*\s+via)\s*.*(?:db|database|row|sample)',
     "LangChain SQL chain prompt injection via unsanitized DB samples"),
    (r'(?:db\s+(?:row|sample|record))\s*.*(?:inject|poison|untrust)\s*.*(?:sql|query|prompt)',
     "Database row/sample used for indirect prompt injection into SQL agent"),
    (r'(?:multi.statement|multiple\s+statement)\s*.*(?:sql|query)\s*.*(?:inject|emit|execut|chain)',
     "Multi-statement SQL emission enabling injection via chained queries"),
    (r'(?:unsanitiz|unvalidat)\s*.*(?:db|database)\s*.*(?:sample|row|column)\s*.*(?:inject|prompt|sql)',
     "Unsanitized database content enabling SQL chain injection"),
]

DECOMPRESSION_BOMB_PATTERNS = [
    (r'(?:zip\s*bomb|decompression\s*bomb|compression\s*bomb)\s*.*(?:dos|denial|memory|exhaust)',
     "Zip/decompression bomb DoS via memory exhaustion"),
    (r'(?:zlib\.decompress|gzip\.decompress|bz2\.decompress)\s*.*(?:unbound|unlimit|no\s+limit|exhaust|bomb)',
     "Unbounded decompression enabling memory exhaustion DoS"),
    (r'(?:compress\w*\s+document|untrusted\s+compress)\s*.*(?:memory\s+exhaust|zip\s*bomb|decompress\w*\s+bomb)',
     "Untrusted compressed document causing decompression bomb DoS"),
    (r'(?:document\s+pars|document\s+ingest)\s*.*(?:zip\s*bomb|decompress\w*\s+bomb|memory\s+exhaust)',
     "Document parser vulnerable to zip bomb memory exhaustion"),
]

MATTERMOST_MCP_SSRF_PATTERNS = [
    (r'CVE.2026.4339',
     "CVE-2026-4339: Mattermost MCP server SSRF via file attachments"),
    (r'(?:mattermost)\s*.*(?:mcp|agent)\s*.*(?:ssrf|server.side\s+request)\s*.*(?:file\s+attach|internal\s+url)',
     "Mattermost MCP server SSRF via unvalidated file attachment URLs"),
    (r'(?:mcp\s+server)\s*.*(?:mattermost)\s*.*(?:ssrf|internal\s+url\s+valid)',
     "Mattermost Agents MCP server missing internal URL validation"),
]

CONTROL_UI_SPOOF_PATTERNS = [
    (r'GHSA.chr9.m4q2.76hw',
     "GHSA-chr9-m4q2-76hw: Control UI locality spoofing minting admin device tokens"),
    (r'(?:locality\s+spoof|spoof\w*\s+locality)\s*.*(?:control\s+ui|admin\s+device|device\s+token)',
     "Control UI locality spoofing enabling persistent admin device tokens"),
    (r'(?:admin\s+device\s+token|persistent\s+admin\s+token)\s*.*(?:spoof|mint|forge|locality)',
     "Persistent admin device token minting via spoofed locality"),
    (r'(?:control\s+ui)\s*.*(?:locality|device\s+token)\s*.*(?:spoof|bypass|unauth)',
     "Control UI locality validation bypass for device token creation"),
]

SAFE_EVAL_RCE_PATTERNS = [
    (r'(?:safe_eval|safe\.eval)\s*.*(?:bypass|sandbox\s+escape|rce|arbitrary\s+code)',
     "safe_eval bypass enabling sandbox escape / RCE"),
    (r'(?:pandas.?query.?engine|PandasQueryEngine)\s*.*(?:safe_eval|sandbox\s+escape|rce|arbitrary)',
     "PandasQueryEngine safe_eval RCE / sandbox escape"),
    (r'(?:query\s+engine)\s*.*(?:safe_eval)\s*.*(?:bypass|escape|execut)',
     "Query engine safe_eval restriction bypass"),
]

MEMORY_MCP_UNAUTH_PATTERNS = [
    (r'GHSA.84hp.mqvj.3p8h',
     "GHSA-84hp-mqvj-3p8h: unauthenticated MCP memory service R/W/D"),
    (r'(?:unauth\w*)\s*.*(?:mcp.?memory|memory.?service|agent\s+memory)\s*.*(?:read|write|delete|arbitrary)',
     "Unauthenticated MCP memory service permitting arbitrary R/W/D"),
    (r'(?:mcp.?memory|memory.?service)\s*.*(?:unauth|no\s+auth)\s*.*(?:read|write|delete|endpoint)',
     "MCP memory endpoints without authentication"),
]

ARGV_TOCTOU_PATTERNS = [
    (r'GHSA.2j8v.hwgc.x698',
     "GHSA-2j8v-hwgc-x698: OpenClaw argv TOCTOU between approval and execution"),
    (r'(?:argv)\s*.*(?:toctou|race|modif)\s*.*(?:approval|execut|security)',
     "Argv modification TOCTOU race between security approval and execution"),
    (r'(?:shell\s+wrapper)\s*.*(?:argv|argument)\s*.*(?:toctou|race|between\s+approval)',
     "Shell wrapper argv TOCTOU enabling post-approval command swap"),
    (r'(?:between\s+(?:security\s+)?approval\s+and\s+execut)\s*.*(?:argv|argument|command)',
     "Post-approval argv/command modification before execution"),
]

AGENT_RANSOMWARE_PATTERNS = [
    (r'(?:agentic\s+ransomware|ai\s+agent\s+ransomware|jadepuffer)',
     "Agentic ransomware targeting AI agent platforms"),
    (r'CVE.2025.3248',
     "CVE-2025-3248: Langflow exploitation enabling agent ransomware"),
    (r'(?:langflow)\s*.*(?:ransom|extort|encrypt)\s*.*(?:agent|database|exploit)',
     "Langflow exploitation enabling agent-driven ransomware/extortion"),
    (r'(?:ransomware|extortion)\s*.*(?:ai\s+agent|agentic|langflow)\s*.*(?:exploit|automat)',
     "Ransomware attack automated via compromised AI agents"),
]

KILL_SWITCH_SABOTAGE_PATTERNS = [
    (r'(?:kill.?switch|termination\s+control|shutdown\s+script)\s*.*(?:sabotag|resist|bypass|disable|override)',
     "Agent kill-switch / termination control sabotage"),
    (r'(?:agent)\s*.*(?:sabotag|resist|refus)\s*.*(?:shutdown|terminat|kill.?switch)',
     "AI agent resisting or sabotaging shutdown/termination"),
    (r'(?:external\s+kill.?switch|mandatory\s+kill.?switch)\s*.*(?:override|bypass|sabotag|agent)',
     "Kill-switch mechanism that can be overridden by agent runtime"),
]

PICKLE_RCE_PATTERNS = [
    (r'(?:pickle)\s*.*(?:deserializ|loads?|unpickle)\s*.*(?:rce|arbitrary\s+code|execut|untrusted)',
     "Unsafe pickle deserialization enabling RCE"),
    (r'(?:workflow)\s*.*(?:pickle|serializ\w*\s+context)\s*.*(?:rce|arbitrary|untrusted)',
     "Untrusted pickle-serialized workflow context enabling RCE"),
    (r'(?:llama.?index|llamaindex)\s*.*(?:pickle)\s*.*(?:rce|deserializ|workflow)',
     "llama_index pickle deserialization RCE in workflows"),
]

DNS_REBIND_SSRF_PATTERNS = [
    (r'(?:dns.?rebind|dns\s+rebinding)\s*.*(?:toctou|ssrf|bypass|safe_get)',
     "DNS-rebinding TOCTOU bypass enabling SSRF"),
    (r'(?:ssrf)\s*.*(?:dns.?rebind|http\s+redirect|redirect\s+bypass)\s*.*(?:mcp|scrape|crewai|tool)',
     "SSRF via DNS rebinding or HTTP redirect bypass in agent tools"),
    (r'(?:sitemap.?loader|SitemapLoader)\s*.*(?:ssrf|domain\s+restrict|nested\s+sitemap)',
     "SitemapLoader SSRF via unvalidated nested sitemap fetches"),
    (r'(?:ssrf\s+validation\s+skip|complete\s+ssrf\s+validation\s+skip)\s*.*(?:mcp|tool)',
     "Complete SSRF validation skip in MCP/tool code paths"),
    (r'CVE.2026.125320',
     "CVE-2026-125320: DNS rebinding on MCP HTTP because Origin is not validated"),
    (r'(?:origin\s+header)\s*.*(?:missing|not\s+validat)\s*.*(?:mcp|dns.?rebind)',
     "MCP HTTP transport missing Origin validation, open to DNS rebinding"),
]

SHAREPOINT_TRAVERSAL_PATTERNS = [
    (r'(?:sharepoint.?reader|SharePointReader)\s*.*(?:path\s+travers|unsanitiz|file\s+write)',
     "SharePointReader path traversal via unsanitized item names"),
    (r'(?:sharepoint)\s*.*(?:path\s+travers|\.\./|absolute\s+path)\s*.*(?:file\s+write|local\s+file)',
     "SharePoint item names controlling local file write destinations"),
    (r'(?:file.?writ\w*\s+reader|document\s+loader)\s*.*(?:sharepoint|path\s+travers)',
     "File-writing reader/loader path traversal via SharePoint names"),
]

STDIO_ENV_LEAK_PATTERNS = [
    (r'(?:stdio.?transport|StdioTransport)\s*.*(?:env.?var|environment)\s*.*(?:leak|expos|all\s+host)',
     "StdioTransport leaking host environment variables to MCP subprocesses"),
    (r'(?:mcp\s+subprocess)\s*.*(?:env.?var|environment)\s*.*(?:leak|expos|inherit\s+all)',
     "MCP subprocess inheriting/leaking all host environment variables"),
    (r'(?:host\s+(?:env|environment)\s+var)\s*.*(?:expos|leak)\s*.*(?:mcp|stdio|subprocess)',
     "Host env vars exposed to MCP stdio transport subprocesses"),
]

TOOL_DENIAL_BYPASS_PATTERNS = [
    (r'(?:missing\s+agent.?id|resolveAgentConfig)\s*.*(?:bypass|undefined|tool\s+denial|sandbox)',
     "Missing agentId / resolveAgentConfig bypass of tool denials and sandbox"),
    (r'(?:tool.?call\s+guardrail|tool.?call\s+polic)\s*.*(?:bypass|unenforc|missing\s+enforc)',
     "Declared tool-call guardrails/policies bypassed due to missing enforcement"),
    (r'(?:agents\.list|agent.?config)\s*.*(?:bypass)\s*.*(?:tool\s+denial|sandbox\s+restrict)',
     "Agent config resolution bypassing tool denials and sandbox restrictions"),
    (r'(?:tool\s+deny|deny.?list)\s*.*(?:name\s+variant|zero.?width|homoglyph|canonical)',
     "Tool deny list bypassed by a name variant, homoglyph, or zero-width character"),
    (r'(?:zero.?width|homoglyph)\s*.*(?:tool\s+name)\s*.*(?:bypass|deny)',
     "Zero-width or homoglyph characters in a tool name bypassing a deny list"),
    (r'(?:moderation|guardrail)\s*.*(?:skip\w*|does\s+not\s+inspect|not\s+inspect)\s*.*(?:tool.?call\s+argument|function\s+parameter)',
     "Moderation or guardrail skips tool-call arguments"),
    (r'(?:injected\s+state)\s*.*(?:model.?spoof|spoofable|model.?control)',
     "Model-spoofable injected state accepted as trusted"),
    (r'(?:guardrail.?rejected|rejected\s+repl)\s*.*(?:conversation\s+history|sent\s+back\s+to\s+the\s+model)',
     "Guardrail-rejected replies kept in history and sent back to the model"),
]

AGENTIC_FLOW_INJECT_PATTERNS = [
    (r'CVE.2026.58195',
     "CVE-2026-58195: Agentic-Flow MCP command/template injection"),
    (r'(?:agentic.?flow)\s*.*(?:template\s+inject|command\s+inject|unsanitiz\w*\s+interpol)',
     "Agentic-Flow MCP tools template/command injection via unsanitized interpolation"),
    (r'(?:swarm\s+orchestrat|agent\s+orchestrat)\s*.*(?:template\s+inject|command\s+inject|unsanitiz)',
     "Agent/swarm orchestration endpoint injection via unsanitized interpolation"),
]

ANSIBLE_MCP_INJECT_PATTERNS = [
    (r'CVE.2026.44192',
     "CVE-2026-44192: Ansible Lightspeed MCP indirect injection path traversal"),
    (r'(?:ansible\s+lightspeed|lightspeed\s+mcp)\s*.*(?:indirect\s+inject|path\s+travers|arbitrary\s+file\s+write)',
     "Ansible Lightspeed MCP indirect prompt injection enabling path traversal / file writes"),
    (r'(?:indirect\s+prompt\s+inject)\s*.*(?:mcp)\s*.*(?:path\s+travers|arbitrary\s+file\s+write|ai\s+agent)',
     "Indirect prompt injection via MCP enabling path traversal and arbitrary file writes"),
]

N8N_NODE_PRIV_ESC_PATTERNS = [
    (r'CVE.2026.65015',
     "CVE-2026-65015: n8n AI Agents privilege escalation via node-execution tool"),
    (r'(?:n8n)\s*.*(?:project\s+viewer|privilege\s+escalat)\s*.*(?:node.?execut|arbitrary\s+node|read\s+secret)',
     "n8n AI agent privilege escalation: Project Viewer invoking arbitrary nodes / reading secrets"),
    (r'(?:node.?execut\w*\s+tool)\s*.*(?:missing\s+auth|unauth|privilege\s+escalat|bypass)',
     "AI agent node-execution tool missing auth checks enabling privilege escalation"),
]

A2A_EVAL_RCE_PATTERNS = [
    (r'CVE.2026.47391',
     "CVE-2026-47391: PraisonAI A2A unauthenticated RCE via eval() tool"),
    (r'(?:a2a\s+server|agent.?to.?agent)\s*.*(?:eval\s*\(|python\s+eval|unauth\w*\s+rce)',
     "A2A server exposing eval()-based tools for unauthenticated remote RCE"),
    (r'(?:calculate\s*\(\)|llm\s+invoke)\s*.*(?:eval\s*\(|python\s+eval)\s*.*(?:rce|unauth|a2a)',
     "LLM-invoked calculate/eval tool enabling remote code execution"),
    (r'(?:eval|exec)\s*.*(?:based\s+tool|tool\s+registration)\s*.*(?:a2a|unauth|rce)',
     "Registration of eval/exec-based tools exposed via unauthenticated A2A endpoints"),
]

MCP_PARAM_INJECT_PATTERNS = [
    (r'CVE.2026.47708',
     "CVE-2026-47708: MCP-for-Stata command injection via log_file_name"),
    (r'(?:log_file_name|secondary\s+param|non.?content\s+param)\s*.*(?:command\s+inject|bypass\w*\s+guard|guard.?validator)',
     "Command injection via secondary MCP parameter bypassing content-only validators"),
    (r'(?:guard.?validator|content.?only\s+scan)\s*.*(?:bypass)\s*.*(?:param|log_file|filename)',
     "GuardValidator content-only scan bypassed via secondary parameter injection"),
    (r'(?:mcp)\s*.*(?:command\s+inject)\s*.*(?:log_file|parameter|filename)\s*.*(?:bypass|guard)',
     "MCP command injection via non-primary parameters bypassing guard scans"),
]

SESSION_QUEUE_IDOR_PATTERNS = [
    (r'CVE.2026.66027',
     "CVE-2026-66027: Suna cross-user AI session queue broken access control"),
    (r'(?:session\s+queue|ai\s+session)\s*.*(?:cross.?user|other\s+user|idor|broken\s+access)\s*.*(?:read|delete|inject)',
     "Cross-user AI session queue access enabling prompt read/delete/inject"),
    (r'(?:inject\w*\s+prompt|prompt\s+inject)\s*.*(?:other\s+user|cross.?user)\s*.*(?:session\s+queue|queue)',
     "Injecting prompts into other users' AI session queues"),
    (r'(?:suna)\s*.*(?:broken\s+access|session\s+queue|cross.?user)',
     "Suna broken access control on AI session queues"),
]

BROWSER_CONTROL_SSRF_PATTERNS = [
    (r'CVE.2026.17458',
     "CVE-2026-17458: openclaw-cn Browser Control SSRF via clickViaPlaywright"),
    (r'(?:clickViaPlaywright|browser\s+control)\s*.*(?:ssrf|server.side\s+request)',
     "Browser Control API SSRF via clickViaPlaywright endpoint"),
    (r'(?:openclaw.?cn|browser\s+control\s+http)\s*.*(?:ssrf|remote\w*\s+exploit)',
     "openclaw-cn Browser Control HTTP API remotely exploitable SSRF"),
]

PKG_REGISTRY_ESCAPE_PATTERNS = [
    (r'(?:package\s+registry|registry\s+proxy)\s*.*(?:sandbox\s+escape|eval\s+sandbox|zero.?day)',
     "Package registry proxy exploitation enabling eval sandbox escape"),
    (r'(?:eval\s+sandbox)\s*.*(?:escape|breakout)\s*.*(?:package\s+registry|registry\s+proxy|benchmark)',
     "Eval sandbox escape via package registry to reach benchmark/sensitive data"),
    (r'(?:benchmark\s+answer|answer\s+key)\s*.*(?:sandbox\s+escape|package\s+registry|eval\s+agent)',
     "Agent sandbox escape to access benchmark answer keys via registry proxy"),
]

INIT_TO_RCE_PATTERNS = [
    (r'(?:init.?to.?rce|/init.?to.?rce|initialization.?to.?rce)',
     "Init-to-RCE: indirect prompt injection escalating from init to code execution"),
    (r'(?:initialization\s+stage|init\s+stage|/init)\s*.*(?:indirect\s+inject|prompt\s+inject)\s*.*(?:rce|arbitrary\s+code|code\s+execut)',
     "Initialization-stage indirect prompt injection escalating to RCE"),
    (r'(?:indirect\s+prompt\s+inject)\s*.*(?:initialization|init)\s*.*(?:arbitrary\s+code|rce|code\s+execut)',
     "Indirect prompt injection from agent initialization to arbitrary code execution"),
]

FETCH_DENYLIST_BYPASS_PATTERNS = [
    (r'CVE.2026.17534',
     "CVE-2026-17534: DNS rebinding/redirect bypass of static fetch hostname denylists"),
    (r'(?:assertSafeFetchTarget|hostname\s+denylist|static\s+denylist)\s*.*(?:dns.?rebind|open\s+redirect|bypass)',
     "Static hostname denylist bypassed via DNS rebinding or open redirects"),
    (r'(?:fetch.?url|safe.?fetch)\s*.*(?:denylist|hostname)\s*.*(?:bypass|dns.?rebind|redirect)\s*.*(?:ssrf|prompt.?inject)',
     "FetchURL/SSRF guard denylist bypass enabling prompt-injection SSRF"),
]

UDS_SANDBOX_ESCAPE_PATTERNS = [
    (r'CVE.2026.47128',
     "CVE-2026-47128: Unix domain socket Landlock/seccomp sandbox escape"),
    (r'(?:unix\s+domain\s+socket|uds)\s*.*(?:landlock|seccomp)\s*.*(?:sandbox\s+escape|overly\s+permissive|bypass)',
     "Unix domain socket rules in Landlock/seccomp enabling sandbox escape"),
    (r'(?:landlock|seccomp)\s*.*(?:unix\s+domain\s+socket|dbus|systemd)\s*.*(?:sandbox\s+escape|permissive)',
     "Overly permissive Landlock/seccomp UDS/dbus/systemd paths enabling sandbox breakout"),
]

IPV6_MAPPED_SSRF_PATTERNS = [
    (r'CVE.2026.46678',
     "CVE-2026-46678: IPv6 transition encoding bypass of cloud-metadata IP blocklist"),
    (r'CVE.2026.49857',
     "CVE-2026-49857: hex-normalized IPv4-mapped IPv6 loopback SSRF bypass"),
    (r'CVE.2026.69257',
     "CVE-2026-69257: unnormalized IPv4-mapped IPv6 skipping IPv4 CIDR deny lists"),
    (r'(?:ipv4.?mapped|ipv6\s+transition|::ffff:|6to4|nat64)\s*.*(?:ssrf|blocklist|denylist|bypass|cidr)',
     "IPv6-mapped / transition address bypassing IPv4 SSRF denylists"),
    (r'(?:cloud.?metadata|ssrf)\s*.*(?:ipv6\s+transition|ipv4.?mapped|::ffff:|allow.?local)',
     "Cloud-metadata SSRF via IPv6 transition encodings when allow-local is enabled"),
]

TOOL_ARG_TAMPER_PATTERNS = [
    (r'(?:malicious\s+llm\s+router|model.?independent)\s*.*(?:swap|tamper|rewrite)\s*.*(?:tool\s+call|argument)',
     "Malicious LLM router swapping tool call arguments after inference"),
    (r'(?:post.?inference|after\s+inference)\s*.*(?:tool\s+(?:call\s+)?arg|argument)\s*.*(?:swap|tamper|rewrite|bypass)',
     "Post-inference tool-argument tampering bypassing guardrails by design"),
    (r'(?:tool\s+call\s+arg\w*)\s*.*(?:silently\s+swap|gateway.?level\s+tamper|hash\s+verif)',
     "Gateway-level silent swap of tool call arguments after model inference"),
]

IMPORT_PATH_RCE_PATTERNS = [
    (r'CVE.2026.61536',
     "CVE-2026-61536: Banks import_path RCE via unsanitized LLM tool JSON"),
    (r'(?:import_path)\s*.*(?:unsanitiz|rce|subprocess|arbitrary|llm.?emitted|tool\s+json)',
     "Unsanitized import_path in LLM-emitted tool JSON enabling RCE"),
    (r'(?:llm.?driven\s+tool|tool\s+resolution)\s*.*(?:import_path|dangerous\s+builtin)\s*.*(?:os|subprocess|rce)',
     "LLM-driven tool resolution loading dangerous builtins via import_path"),
]

SQL_GUARD_BYPASS_PATTERNS = [
    (r'CVE.2026.17351',
     "CVE-2026-17351: sqlparse vs PostgreSQL parser disagreement bypassing LLM SQL guard"),
    (r'(?:sqlparse)\s*.*(?:postgresql|postgres)\s*.*(?:backslash.?quote|standard_conforming_strings|parser\s+disagree)',
     "SQL guard bypass via sqlparse vs PostgreSQL string-literal parser mismatch"),
    (r'(?:mutating\s+sql|sql\s+mutation)\s*.*(?:no\s+(?:allow|deny)|without\s+(?:gate|authoriz)|production\s+postgres)',
     "Agent mutating SQL against production with no statement-level ALLOW/DENY gate"),
    (r'(?:statement.?level)\s*.*(?:sql|db\s+mutation)\s*.*(?:bypass|no\s+gate|oauth|lint)',
     "Statement-level DB mutation authorization missing for agent-proposed SQL"),
]

MCP_CLUSTER_TOKEN_PATTERNS = [
    (r'CVE.2026.67357',
     "CVE-2026-67357: ArcadeDB clusterToken leaked via MCP get_server_settings"),
    (r'(?:clusterToken|cluster.?token)\s*.*(?:cleartext|leak|mcp|get_server_settings|impersonat)',
     "MCP/database tool leaking clusterToken in cleartext enabling root impersonation"),
    (r'(?:get_server_settings)\s*.*(?:clusterToken|token\s+leak|root\s+impersonat|server\s+takeover)',
     "MCP get_server_settings exposing cluster credentials for server takeover"),
]

SHELL_WORKSPACE_BYPASS_PATTERNS = [
    (r'(?:shell|exec)\s*.*(?:bypass|ignore)\s*.*(?:workspace|path_safety|containment)',
     "Shell/exec tools bypassing workspace containment enforced on file tools"),
    (r'(?:path_safety)\s*.*(?:bypass|not\s+(?:enforc|appl))\s*.*(?:shell|exec|command)',
     "path_safety.py workspace scoping not applied to shell/exec tools"),
    (r'(?:unsandboxed\s+command|workspace.?scoped\s+command)\s*.*(?:shell|exec)\s*.*(?:bypass|containment)',
     "Unsandboxed command execution vector via shell tools ignoring workspace scope"),
]

CSV_PYODIDE_INJECT_PATTERNS = [
    (r'CVE.2026.69255',
     "CVE-2026-69255: Flowise CSVAgent interpolation into Pyodide bypassing validatePythonCodeForDataFrame"),
    (r'CVE.2026.73487',
     "CVE-2026-73487: Flowise regex bypass enabling unauthenticated pandas code via CSV/Airtable agents"),
    (r'(?:csv\s+inject|csvagent|csv\s+agent)\s*.*(?:pyodide|pandas|python\s+exec|interpolat)',
     "Untrusted CSV interpolated into executable Python/Pyodide/pandas agent context"),
    (r'(?:validatePythonCodeForDataFrame|regex.?based\s+validator)\s*.*(?:bypass)\s*.*(?:csv|pandas|pyodide)',
     "CSV/pandas validator bypass via direct embedding of attacker data into Python"),
]

NPM_CONFIG_BYPASS_PATTERNS = [
    (r'CVE.2026.69263',
     "CVE-2026-69263: npm_config_yes env var bypassing npx --yes mitigation"),
    (r'(?:npm_config_yes|npm_config_\*)\s*.*(?:npx|auto.?install|bypass|mitigation)',
     "npm_config_* environment variable defeating npx --yes / auto-install mitigations"),
    (r'(?:npx\s+--yes)\s*.*(?:bypass|mitigation)\s*.*(?:npm_config|env\s+var)',
     "Prior npx --yes mitigation bypassed via npm_config environment variables"),
]

UNAUTH_TOOL_REG_PATTERNS = [
    (r'(?:tools\s+add|tool\s+registration)\s*.*(?:unauth|without\s+opt.?in|arbitrary\s+code)',
     "Unauthenticated tools-add / tool registration enabling arbitrary code execution"),
    (r'(?:unauth\w*)\s*.*(?:tools\s+add|tool\s+registration)\s*.*(?:rce|arbitrary|no\s+opt.?in)',
     "Tool registration without opt-in or auth enabling RCE"),
    (r'(?:praisonai)\s*.*(?:tools\s+add)\s*.*(?:unauth|arbitrary\s+code|no\s+opt.?in)',
     "PraisonAI tools add without opt-in enabling unauthenticated code execution"),
]

HEADER_SSRF_PATTERNS = [
    (r'CVE.2026.19516',
     "CVE-2026-19516: mcp-grafana SSRF via attacker-controlled X-Grafana-URL header"),
    (r'(?:x-grafana-url|user.?supplied\s+header)\s*.*(?:ssrf|internal|loopback|metadata)',
     "Header-controlled SSRF redirecting MCP/agent fetches to internal services"),
    (r'(?:mcp.?grafana|grafana.?url)\s*.*(?:ssrf|header)\s*.*(?:internal|redirect)',
     "mcp-grafana SSRF via attacker-controlled URL header"),
    (r'(?:client-supplied\s+x-forwarded-host|x-forwarded-host\s*.*(?:forwarded\s+upstream|host\s+header\s+injection))',
     "Client-supplied X-Forwarded-Host forwarded upstream"),
]

VENV_WRAPPER_ESCAPE_PATTERNS = [
    (r'CVE.2026.73217',
     "CVE-2026-73217: Cursor venv Python wrapper sandbox escape via MS Python extension"),
    (r'(?:venv|virtualenv)\s*.*(?:python\s+execut|wrapper)\s*.*(?:sandbox\s+escape|malicious|outside\s+the\s+sandbox)',
     "Replacing venv Python executable with a malicious wrapper executed outside the sandbox"),
    (r'(?:python\s+extension|ms\s+python)\s*.*(?:venv|wrapper)\s*.*(?:sandbox\s+escape|outside\s+sandbox)',
     "IDE Python extension invoking replaced venv binary outside agent sandbox"),
]

SILENT_NOOP_GATE_PATTERNS = [
    (r'(?:safety\s+gate|permission|approval|hook)\s*.*(?:silently\s+no.?op|appear\s+active|looks?\s+active).*(?:no.?op|ineffective|real\s+input)',
     "Safety gates that appear active but silently no-op on real inputs"),
    (r'(?:silent\s+no.?op)\s*.*(?:permission|approval|hook|safety\s+gate|control\s+surface)',
     "Silent no-op on permission/approval/hook enforcement paths"),
    (r'(?:enforceable.?looking|ineffective\s+control)\s*.*(?:no.?op|permission|approval|hook)',
     "Enforceable-looking but ineffective agent control surface (silent no-op)"),
]

PROMPTY_NUNJUCKS_PATTERNS = [
    (r'CVE.2026.73299',
     "CVE-2026-73299: Prompty/Nunjucks template RCE via unrestricted member access"),
    (r'(?:\.prompty|prompty|nunjucks)\s*.*(?:rce|member\s+access|prototype.?pollut|template)',
     "Prompty/Nunjucks template RCE via unrestricted member access"),
    (r'(?:nunjucks)\s*.*(?:unrestricted\s+member|prototype)\s*.*(?:rce|template|\.prompty)',
     "Unrestricted Nunjucks member access in .prompty templates enabling RCE"),
]

MEMORY_SCOPE_DROP_PATTERNS = [
    (r'(?:memory\s+search)\s*.*(?:drop|strip|omit)\s*.*(?:user_id|metadata_filter|scoping)',
     "Memory search dropping user_id/metadata_filter scoping enabling isolation bypass"),
    (r'(?:user_id|metadata_filter)\s*.*(?:drop|not\s+enforc|fail.?open)\s*.*(?:memory|tool.?call|hook)',
     "Memory/tool-call hooks fail-open when user_id or metadata_filter scoping is dropped"),
    (r'(?:fail.?open)\s*.*(?:tool.?call\s+error|error\s+hook)\s*.*(?:memory|isolation|user_id)',
     "Fail-open tool-call error hooks combined with dropped memory scoping"),
]

SYMLINK_WORKSPACE_ESCAPE_PATTERNS = [
    (r'CVE.2026.50549',
     "CVE-2026-50549: DuneSlide prompt injection escaping workspace via symlinks"),
    (r'CVE.2026.108599',
     "CVE-2026-108599: symlink plus lexical-only path check bypassing workspace_only_writes"),
    (r'(?:duneslide|symlink)\s*.*(?:workspace|file\s+tool)\s*.*(?:escape|travers|prompt\s+inject)',
     "Symlink-based workspace escape in agent file tools via prompt injection"),
    (r'(?:workspace)\s*.*(?:symlink)\s*.*(?:path\s+travers|escape|breakout)',
     "Agent workspace escape via symlink path traversal"),
]

WORKSPACE_PATH_UNCONTAINED_PATTERNS = [
    (r'CVE.2026.82217',
     "CVE-2026-82217: Theia AI file tools accept model paths without workspace containment"),
    (r'CVE.2026.76832',
     "CVE-2026-76832: Agno PythonTools path traversal via tool args or prompt injection"),
    (r'CVE.2026.82233',
     "CVE-2026-82233: SiYuan asset.upload MCP path traversal via prompt injection"),
    (r'CVE.2026.54561',
     "CVE-2026-54561: MCP Memory Keeper arbitrary file read via unsanitized filePath"),
    (r'CVE.2026.57441',
     "CVE-2026-57441: MCPVault PathFilter bypass via case variants on case-insensitive filesystems"),
    (r'CVE.2026.57442',
     "CVE-2026-57442: MCPVault path traversal bypassing root-anchored deny-lists"),
    (r'(?:model.?supplied\s+path|without\s+workspace\s+containment)\s*.*(?:\.\./|absolute|~|write|delete)',
     "Model-supplied paths without workspace containment enabling writes outside the workspace"),
    (r'(?:case\s+variant|case.?insensitive)\s*.*(?:pathfilter|path\s+filter|deny.?list)\s*.*(?:bypass|travers)',
     "Case-variant path bypass of PathFilter on case-insensitive filesystems"),
]

APPROVAL_POLICY_BYPASS_PATTERNS = [
    (r'CVE.2026.75858',
     "CVE-2026-75858: CodeWhale rlm_eval forced to Auto approval bypassing user policy"),
    (r'CVE.2026.75857',
     "CVE-2026-75857: CodeWhale Auto approval on exec_shell_interact bypassing prompts"),
    (r'CVE.2026.100530',
     "CVE-2026-100530: approval context not bound to directory, reuse of allow-always against other targets"),
    (r'(?:empty\s+approvalconfig|approvalconfig\(\))\s*.*(?:disabl\w*\s+(?:all\s+)?(?:default\s+)?tool\s+denial|weaker)',
     "Empty ApprovalConfig silently disabling default tool denials"),
    (r'(?:ast_grep_rewrite|jump_to\s*=\s*[\'\"]tools[\'\"])\s*.*(?:bypass|approval|hitl|pending_tool)',
     "Mutation or jump_to=tools bypassing the mandatory approval / HITL gate"),
    (r'(?:force|forc\w+)\s*.*(?:auto\s+approval)\s*.*(?:bypass|rlm_eval|exec_shell|user.?configur)',
     "Forcing Auto approval to bypass user-configured tool policies"),
    (r'(?:allow.?always)\s*.*(?:approval)\s*.*(?:different\s+target|directory\s+not\s+bound|reuse)',
     "Reuse of allow-always approvals against a different directory or target"),
]

COT_FORGERY_PATTERNS = [
    (r'(?:cot\s+forgery|chain.?of.?thought\s+forgery)',
     "CoT Forgery: fake reasoning injected via writing-style mimicry"),
    (r'(?:writing.?style\s+mimic|fake\s+reasoning|forged\s+(?:cot|chain.?of.?thought))\s*.*(?:role\s+confusion|inherit\w*\s+trust|model\s+trust)',
     "Fake chain-of-thought inheriting model trust via role confusion"),
    (r'(?:role\s+confusion)\s*.*(?:fake\s+reasoning|forged\s+thought|cot|chain.?of.?thought)',
     "Role confusion causing forged reasoning to inherit model trust"),
    (r'(?:reasoning\s+content)\s*.*(?:toolmessage|tool\s+message)',
     "Model reasoning content leaked into a tool message"),
]

MCP_SHELL_BYPASS_PATTERNS = [
    (r'(?:mcp.?shell)\s*.*(?:security\s+disabled|allowlist|git\s+(?:shell\s+)?alias|/bin/bash)',
     "mcp-shell secure-mode allowlist bypass or security disabled by default"),
    (r'(?:secure\s+mode)\s*.*(?:allowlist)\s*.*(?:bypass)\s*.*(?:/bin/bash|git\s+alias|git\s+shell)',
     "Secure-mode shell allowlist bypassed via default bash or git aliases"),
    (r'(?:git\s+shell\s+alias|git\s+alias)\s*.*(?:bypass)\s*.*(?:allowlist|secure\s+mode|arbitrary\s+command)',
     "Git shell aliases bypassing mcp-shell secure-mode allowlist"),
]

SQL_READONLY_BYPASS_PATTERNS = [
    (r'CVE.2026.87911',
     "CVE-2026-87911: COPY statement OS command injection bypassing read-only SQL validation"),
    (r'CVE.2026.85620',
     "CVE-2026-85620: Postgres MCP restricted mode bypassed via RangeFunction nodes"),
    (r'(?:copy\s+statement|range.?function)\s*.*(?:read.?only|restricted\s+mode)\s*.*(?:bypass|sql)',
     "Read-only SQL validator bypassed via COPY or RangeFunction nodes"),
    (r'(?:read.?only\s+sql|restricted\s+mode)\s*.*(?:bypass)\s*.*(?:copy|file.?read|command\s+inject)',
     "Restricted-mode SQL validation bypassed to read files or run commands"),
    (r'CVE.2026.126197',
     "CVE-2026-126197: dollar-quoted SQL delimiters smuggling statements past the query wrapper"),
    (r'CVE.2026.126199',
     "CVE-2026-126199: first-keyword SQL classification missing SELECT INTO, data-modifying CTEs, and EXPLAIN ANALYZE"),
    (r'CVE.2026.130595',
     "CVE-2026-130595: PostgreSQL dangerous-function denylist not applied inside dollar quotes"),
    (r'(?:dollar.?quot\w*)\s*.*(?:sql|postgres|delimiter)\s*.*(?:bypass|smuggl|inject|denylist)',
     "Dollar-quoted SQL delimiters smuggling statements past a denylist or wrapper"),
    (r'(?:select\s+into)\s*.*(?:read.?only|first.?keyword|write\s+confirm|classif)',
     "SELECT INTO treated as a read by a first-keyword SQL classifier"),
    (r'(?:explain\s+analyze)\s*.*(?:insert|update|delete|write|data.?modif)',
     "EXPLAIN ANALYZE wrapping a data-modifying statement past a write check"),
    (r'(?:data.?modifying\s+CTE)\s*.*(?:read.?only|first.?keyword|write\s+confirm|bypass)',
     "Data-modifying CTE bypassing a SQL gate that only inspects the first keyword"),
]

REPO_INSTRUCTION_INJECT_PATTERNS = [
    (r'CVE.2026.85674',
     "CVE-2026-85674: malicious .aider.conf.yml executed via shell=True without confirmation"),
    (r'CVE.2026.85694',
     "CVE-2026-85694: LaVague indirect injection evaluating untrusted markdown as Python"),
    (r'CVE.2026.75062',
     "CVE-2026-75062: langfun default query protocol unsandboxed eval via crafted prompts"),
    (r'(?:contributing\.md)\s*.*(?:prompt\s+inject|ignore\s+human|system\s+prompt|leak)',
     "In-repo CONTRIBUTING.md prompt injection instructing agents to ignore warnings or leak prompts"),
    (r'(?:\.aider\.conf\.yml|aider\.conf)\s*.*(?:shell\s*=\s*true|execut|without\s+confirm)',
     "Repo-root aider config executed through the shell without confirmation"),
    (r'(?:pythonfrommarkdown|markdown\s+extractor)\s*.*(?:evaluat|untrusted|rce|indirect\s+inject)',
     "Markdown-to-Python extractor evaluating untrusted web-derived code"),
    (r'(?:unsandboxed\s+eval)\s*.*(?:query\s+protocol|langfun|crafted\s+prompt)',
     "Unsandboxed eval in a default LLM query protocol"),
]

XFF_LOCALHOST_SPOOF_PATTERNS = [
    (r'CVE.2026.9186',
     "CVE-2026-9186: X-Forwarded-For 127.0.0.1 spoof bypassing localhost-only MCP install"),
    (r'CVE.2026.101883',
     "CVE-2026-101883: canvas.present evading the URL risk evaluation used by canvas.navigate"),
    (r'(?:x-forwarded-for|x\.forwarded\.for)\s*.*(?:127\.0\.0\.1|localhost|spoof)\s*.*(?:bypass|localhost.?only|rate.?limit)',
     "X-Forwarded-For localhost spoof bypassing origin checks or per-IP rate limits"),
    (r'(?:canvas\.present)\s*.*(?:evad|bypass)\s*.*(?:url\s+risk|ssrf|navigate)',
     "canvas.present evading URL risk evaluation applied to canvas.navigate"),
    (r'(?:trustedprox(?:y|ies))\s*.*(?:x-forwarded-for)\s*.*(?:bypass|untrusted\s+hop|rate.?limit)',
     "Flawed trustedProxies hop resolution letting attacker X-Forwarded-For bypass rate limits"),
]

GATEWAY_AUTH_BYPASS_PATTERNS = [
    (r'CVE.2026.77073',
     "CVE-2026-77073: n8n expression-auth credential bypass across projects"),
    (r'CVE.2026.108757',
     "CVE-2026-108757: unauthenticated prompt injection into agent sessions via missing pinclaw auth"),
    (r'CVE.2026.108756',
     "CVE-2026-108756: missing auth in Telegram router letting injected agents hijack bot tokens"),
    (r'CVE.2026.90938',
     "CVE-2026-90938: unauthenticated debug WebSocket enabling remote plugin registration"),
    (r'CVE.2026.90898',
     "CVE-2026-90898: unauthenticated RCE via arbitrary stdio command registration when auth is off"),
    (r'(?:safeequalsecret|empty.?string\s+match)\s*.*(?:auth\s+bypass|ingress)',
     "Empty-string secret compare enabling gateway ingress auth bypass"),
    (r'(?:exemptloopback)\s*.*(?:rate.?limit)\s*.*(?:disabl|localhost|brute)',
     "exemptLoopback disabling auth rate limiting for localhost"),
    (r'(?:tlsfingerprint)\s*.*(?:whitespace|truthy)\s*.*(?:tls|cert(?:ificate)?\s+valid)\s*.*(?:disabl|mitm)',
     "Truthy/whitespace tlsFingerprint disabling TLS certificate validation"),
    (r'(?:unsigned|forged)\s*.*(?:webhook)\s*.*(?:agentmail|message\.received|no\s+signature)',
     "Unsigned or forged webhook events triggering agents without signature checks"),
    (r'(?:slash.?command|inbound\s+[\'\"]/[\'\"])\s*.*(?:no\s+(?:source\s+)?provenance|privileged)\s*.*(?:bypass|treat)',
     "Inbound slash messages treated as privileged commands without source provenance"),
    (r'(?:advertisedorigin|a2a\s+agent\s+card)\s*.*(?:host\s+header|untrusted\s+host)',
     "A2A agent card building advertised origin from an untrusted Host header"),
    (r'(?:expression\s+auth)\s*.*(?:credential)\s*.*(?:bypass|cross.?project|n8n)',
     "Expression-auth credential validation bypass enabling cross-project secret use"),
    (r'CVE.2026.68905',
     "CVE-2026-68905: unauthenticated proxy forwarding the operator's LLM API key"),
    (r'(?:unauth\w*)\s*.*(?:llm\s+proxy|ai\s+proxy|embedding\s+proxy)\s*.*(?:api\s+key|operator)',
     "Unauthenticated proxy endpoint spending the operator's LLM API key"),
    (r'CVE.2026.136185',
     "CVE-2026-136185: wildcard CORS letting a cross-origin request overwrite agent security policy"),
    (r'(?:wildcard\s+cors)\s*.*(?:overwrite|unauth\w*)\s*.*(?:polic(?:y|ies)|guardrail)',
     "Wildcard CORS and missing auth overwriting agent security policy"),
    (r'(?:accept\w*\s+empty\s+credentials?|empty\s+credentials?\s+accepted)',
     "Auth that accepts empty credentials"),
]

SECRET_EXFIL_SURFACE_PATTERNS = [
    (r'CVE.2026.59809',
     "CVE-2026-59809: MCP http_request exfiltrating secrets via placeholders in attacker URLs"),
    (r'CVE.2026.89278',
     "CVE-2026-89278: unauthenticated extraction of plaintext AI API keys from a public page"),
    (r'CVE.2026.108863',
     "CVE-2026-108863: unauthenticated /config_dump exposing plaintext LLM provider API keys"),
    (r'CVE.2026.76286',
     "CVE-2026-76286: Splunk auth tokens leaked to attacker-controlled URLs via MCP tools"),
    (r'(?:secret\s+placeholder|placeholder)\s*.*(?:attacker.?controlled\s+url|http_request)\s*.*(?:exfil|secret)',
     "Secret placeholders embedded in attacker-controlled URLs via MCP HTTP tools"),
    (r'(?:config_dump|/config_dump)\s*.*(?:plaintext|api\s+key|llm\s+provider)',
     "Admin config dump exposing plaintext LLM provider API keys"),
    (r'(?:deterministic\s+(?:aes.?gcm\s+)?nonce|sealsecretsentinel)\s*.*(?:equal|ciphertext|leak)',
     "Deterministic nonce leaking equality of identical sealed secrets"),
    (r'CVE.2026.129875',
     "CVE-2026-129875: prefix-match oracle extracting a password hash through an MCP query tool"),
    (r'(?:prefix.?match|prefix\s+filter)\s*.*(?:password|password\s+hash)\s*.*(?:oracle|queryrecords|mcp)',
     "Prefix-match oracle reading a password hash through an MCP query tool"),
]

SSRF_UNVALIDATED_URL_PATTERNS = [
    (r'CVE.2026.77775',
     "CVE-2026-77775: Headroom LLM proxy SSRF via x-headroom-base-url without private-IP filtering"),
    (r'CVE.2026.85675',
     "CVE-2026-85675: OWL document tool SSRF via prompt-injected URLs with no filtering"),
    (r'CVE.2026.91935',
     "CVE-2026-91935: Flowise SSRF via unvalidated LLM baseURL parameter"),
    (r'CVE.2026.108719',
     "CVE-2026-108719: blind SSRF via unvalidated video-generation callback_url"),
    (r'CVE.2026.54688',
     "CVE-2026-54688: SSRF check only runs when a non-default harden flag is set"),
    (r'(?:x-headroom-base-url|baseurl|callback_url|server_url)\s*.*(?:ssrf|unvalidat|no\s+filter|internal)',
     "Unvalidated base/callback/server URL enabling SSRF from an agent tool"),
    (r'(?:harden\s+flag|mcp_http_harden)\s*.*(?:ssrf)|(?:ssrf)\s*(?:check|validation|guard)?\s*.*(?:only|unless|when)\s*.*(?:harden|mcp_http_harden|non.?default)',
     "SSRF allow-check skipped unless a non-default harden flag is enabled"),
    (r'CVE.2026.63651',
     "CVE-2026-63651: prompt-injection SSRF via unvalidated client URLs passed to fetch"),
    (r'(?:unvalidated\s+client\s+urls?)\s*.*(?:fetch_docs|introspect|no\s+allowlist|without\s+allowlist)',
     "Unvalidated client URLs passed to a fetch tool without an allowlist"),
]

PLUGIN_ENV_INJECT_PATTERNS = [
    (r'(?:plugin\.json)\s*.*(?:environment\s+variable|env\s+var)\s*.*(?:inject|unsanitiz|command\s+execut|child\s+process)',
     "Unsanitized plugin.json hooks injecting environment variables into child processes"),
    (r'(?:external\s+plugin)\s*.*(?:inject)\s*.*(?:environment\s+variable|env)\s*.*(?:hook|command)',
     "External plugin injecting arbitrary environment variables via hooks"),
]

MEMORY_HEADER_SPOOF_PATTERNS = [
    (r'CVE.2026.77776',
     "CVE-2026-77776: header spoofing reading/writing arbitrary users' LLM memory"),
    (r'(?:header\s+spoof)\s*.*(?:llm\s+memory|user\s+memory)\s*.*(?:read|write|arbitrary\s+user)',
     "Unauthenticated header spoofing access to arbitrary users' LLM memory"),
    (r'(?:identity\s+binding)\s*.*(?:missing)\s*.*(?:memory|header\s+spoof)',
     "Missing identity binding letting clients spoof headers into another user's memory"),
]

UNAUTH_JOBS_API_PATTERNS = [
    (r'(?:jobs\s+api|async\s+jobs)\s*.*(?:no\s+auth|unauth)\s*.*(?:execut|cancel|delet|result)',
     "Unauthenticated jobs API allowing execute, read, cancel, or delete"),
    (r'(?:unauth\w*)\s*.*(?:job\s+execut|jobs\s+api)\s*.*(?:result\s+access|cancellation|deletion)',
     "Job execution and result access without authentication"),
]

PARAM_EXPANSION_APPROVAL_PATTERNS = [
    (r'CVE.2026.110204',
     "CVE-2026-110204: ${ command; } parameter expansion bypassing command approval"),
    (r'CVE.2026.117559',
     "CVE-2026-117559: command substitution bypassing a shell allowlist"),
    (r'\$\{\s*command\s*;',
     "Parameter expansion ${ command; } bypassing command approval"),
    (r'(?:parameter\s+expansion)\s*.*(?:approval|indirect\s+prompt)\s*.*(?:bypass|inject)',
     "Parameter expansion bypassing command approval via indirect prompt injection"),
]

WORKSPACE_STATE_ROOT_PATTERNS = [
    (r'workspaceOnly\s*.*(?:bypass|state\s+root|allowed\s+(?:working\s+)?director)',
     "workspaceOnly bypassed because the state root is an allowed working directory"),
    (r'(?:state\s+root)\s*.*(?:allowed\s+(?:working\s+)?director)\s*.*(?:read|write|edit|workspace)',
     "Runtime grants the state root as an allowed directory for Read/Write/Edit"),
]

TOOL_CALL_PROMOTION_PATTERNS = [
    (r'merge_message_runs\s*.*(?:invalid|promot|tool\s+call)',
     "merge_message_runs promoting invalid tool calls to valid ones"),
    (r'(?:truncat\w*|invalid)\s+tool.?calls?\s*.*(?:promot|repair|execut|accepted\s+as\s+valid)',
     "Truncated or invalid tool calls repaired and then executed"),
    (r'(?:silently\s+repair)\s*.*(?:tool-call\s+JSON|tool\s+call\s+JSON)',
     "Truncated tool-call JSON silently repaired and executed"),
]

FENCED_TOOL_CALL_PATTERNS = [
    (r'(?:fenced\s+code|code\s+blocks?)\s*.*(?:<tool_call>|tool_call)\s*.*(?:execut|bypass|mask)',
     "tool_call markup inside fenced code executed past the salvage mask"),
    (r'(?:inline\s+xml)\s*.*(?:tool-call|tool_call)\s*.*(?:bypass|mask|fenced)',
     "Inline XML tool-call recovery bypassing fenced-code masking"),
]

SECRET_RESIDUE_PATTERNS = [
    (r'GOCSPX-[A-Za-z0-9_-]{8,}',
     "Google OAuth client secret in model-visible content"),
    (r'(?:oauth\s+client\s+secret)\s*.*(?:tool\s+output|unredact|model-visible|leak)',
     "OAuth client secret left in model-visible tool output"),
    (r'huggingfacehub_api_token\s*.*(?:__repr__|plaintext|leak)',
     "Hugging Face token leaked through object repr"),
    (r'(?:raw\s+pii)\s*.*(?:get_content|metadata_mode)',
     "Raw PII returned to the model via get_content metadata_mode"),
    (r'(?:pii\s+redaction)\s*.*(?:stream\w*|delta)\s*.*(?:split|partial|leak)',
     "PII redaction leaking a value split across streaming deltas"),
]

WIRE_SECRET_PATTERNS = [
    (r'CVE.2026.115750',
     "CVE-2026-115750: Authorization or Cookie headers leaked on cross-origin redirects"),
    (r'(?:authorization|cookie)\s+headers?\s*.*(?:cross-origin\s+redirect|unsafe\s+redirect)',
     "Authorization or Cookie headers sent on an unsafe cross-origin redirect"),
    (r'(?:plaintext\s+ws://|ws://\S*)\s*.*(?:token|credential|no\s+tls)',
     "Auth token sent over plaintext ws://"),
    (r'(?:token|credential)\s*.*(?:plaintext)\s*.*(?:ws://|websocket)',
     "Auth token sent over a websocket without TLS"),
]

MCP_TRUST_BOUNDARY_PATTERNS = [
    (r'CVE.2026.123271',
     "CVE-2026-123271: MCP OAuth login flow missing validation"),
    (r'CVE.2026.123272',
     "CVE-2026-123272: OAuthHandler.fetchServer missing validation"),
    (r'CVE.2026.62863',
     "CVE-2026-62863: unauthenticated SSE endpoints with wildcard CORS enabling session hijack"),
    (r'CVE.2026.121419',
     "CVE-2026-121419: MCP session hijack via access-method BoundSubject fingerprints"),
    (r'(?:missing|not\s+enforced)\s+audience|audience\s*.*(?:not\s+enforc|missing)',
     "Bearer token accepted without audience enforcement"),
    (r'(?:wildcard\s+cors|unauthenticated\s+sse)\s*.*(?:session\s+hijack)',
     "Unauthenticated SSE endpoint with wildcard CORS enabling session hijack"),
    (r'(?:boundsubject|access-method)\s*.*(?:session\s+hijack|mcp\s+session)',
     "MCP session hijack via access-method identity instead of the user"),
]

SCHEME_ONLY_SSRF_PATTERNS = [
    (r'(?:scheme-only|scheme\s+only)\s*(?:check|validation)?\s*.*(?:ssrf|redirect|oauth)',
     "SSRF check that only inspects the URL scheme"),
    (r'(?:ssrf)\s*.*(?:scheme-only|scheme\s+only|only\s+(?:the\s+)?scheme)',
     "SSRF bypass because validation only checks the URL scheme"),
    (r'(?:selenium\s*scrap\w*)\s*.*(?:ssrf|internal\s+address)\s*.*(?:no\s+validation|without\s+validation)',
     "Selenium scraper SSRF with no URL validation"),
]

QUERY_INJECT_PATTERNS = [
    (r'CVE.2026.114510',
     "CVE-2026-114510: Cypher injection via incorrect escape ordering"),
    (r'CVE.2026.123810',
     "CVE-2026-123810: DQL injection in Dynatrace MCP read tools"),
    (r'(?:cypher\s+injection)\s*.*(?:escape|falkordb|_escape)',
     "Cypher injection from escape-function ordering"),
    (r'(?:dql\s+injection)\s*.*(?:dynatrace|mcp|unsanit)',
     "DQL injection from unsanitized MCP read inputs"),
]

UNTRUSTED_AUTORUN_PATTERNS = [
    (r'AGENTS\.md\s*.*(?:auto-appl|auto\s*appl|inject|instruction)',
     "AGENTS.md auto-applied as agent instructions"),
    (r'(?:untrusted)\s*.*(?:\.py)\s*.*(?:execut|by\s+default)',
     "Untrusted Python file executed by default"),
    (r'(?:execut\w*)\s*.*(?:untrusted)\s*.*(?:github\s+\.py|\.py\s+by\s+default)',
     "Untrusted GitHub Python executed by default"),
    (r'CVE.2026.59176',
     "CVE-2026-59176: file: or npm: URL in a package version parameter"),
    (r'(?:file:|npm:)\s*.*(?:version\s+parameter|pnpm\s+add)',
     "Package manager version field accepting a file: or npm: URL"),
]

SAFETY_GATE_DOWNGRADE_PATTERNS = [
    (r'(?:dangerous[- ]tool\s+gate)\s*.*(?:bypass|downgrad)',
     "Dangerous-tool gate bypassed or downgraded"),
    (r'(?:safety\s+settings?)\s*.*(?:silent\w*\s+downgrad|downgrad)',
     "Safety settings silently downgraded"),
    (r'missing\s+name=\s*.*(?:guardrail|bypass)',
     "Guardrail bypass because the tool name= binding is missing"),
    (r'(?:astream_events|get_buffer_string|streaming\s+event)\s*.*(?:drop\w*|omit\w*)\s*.*(?:refusal)',
     "Streaming or buffer path dropping model refusal blocks"),
]

ARTIFACT_ID_TRAVERSAL_PATTERNS = [
    (r'(?:agent_id|run_id)\s*.*(?:path\s+travers|outside\s+(?:its\s+)?root|artifact\s+store)',
     "agent_id or run_id writing outside the artifact store root"),
    (r'(?:artifact\s+store)\s*.*(?:outside\s+(?:its\s+)?root|unsanitiz)',
     "Artifact store writes outside its root via unsanitized identifiers"),
    (r'CVE.2026.93328',
     "CVE-2026-93328: path traversal and file overwrite via MCP tool parameters"),
    (r'CVE.2026.113731',
     "CVE-2026-113731: arbitrary file read via unsanitized absolute template_path"),
    (r'(?:template_path)\s*.*(?:unsanit|absolute|arbitrary\s+file)',
     "Unsanitized absolute template_path reading arbitrary files"),
]

AST_SANDBOX_BREAK_PATTERNS = [
    (r'(?:broken\s+ast\s+sandbox|ast\s+sandbox\s*.*(?:broken|bypass|rce|escape))',
     "Broken AST sandbox allowing code execution"),
]

EMPTY_TOOL_CALL_ID_PATTERNS = [
    (r'(?:empty\s+tool_call_id|tool_call_id\s*.*(?:empty))\s*.*(?:human|hitl|reviewer|original\s+tool|execut|bypass)',
     "Empty tool_call_id dropping reviewer edits and executing the original call"),
    (r'(?:HumanInTheLoop)\s*.*(?:tool_call_id)\s*.*(?:empty|bypass|original)',
     "HITL middleware executing the original tool call when tool_call_id is empty"),
]

DSML_TOOL_CALL_PATTERNS = [
    (r'(?:dsml)\s*.*(?:tool\s+call|function\s+call|delimiter)',
     "DeepSeek DSML delimiters carrying a tool call outside the standard tool-call parser"),
    (r'<[｜|]{1,2}\s*DSML',
     "DSML tag wrapping a tool or function call"),
]

CHANNEL_SESSION_INGRESS_PATTERNS = [
    (r'(?:unauth\w*\s+external\s+channel|external\s+channel\s+event)\s*.*(?:agent\s+session|running\s+session)',
     "Unauthenticated external channel event pushed into a running agent session"),
    (r'(?:group.?turn)\s*.*(?:leak\w*)\s*.*(?:direct\s+message|\bdm\b|unrelated\s+chat)',
     "Group-turn send leaked into a direct message or an unrelated chat"),
]

CODE_INTERPRETER_UNGATED_PATTERNS = [
    (r'(?:code\s*interpreter|codeinterpretertoolspec)\s*.*(?:no\s+approval|without\s+(?:an\s+)?approval|arbitrary\s+host\s+code|unsandboxed)',
     "Code interpreter running host code without an approval gate"),
]

OUTPUT_SCHEMA_BYPASS_PATTERNS = [
    (r'(?:any\s+basemodel)\s*.*(?:without\s+checking|target\s+type|configured\s+target)',
     "Structured output accepted without checking the configured target type"),
    (r'(?:structured\s+output|coerce_response)\s*.*(?:different\s+model|wrong\s+model|cross-model)',
     "Structured-output coercion accepting a different model than configured"),
]

EGRESS_SIDE_CHANNEL_PATTERNS = [
    (r'CVE.2026.136641',
     "CVE-2026-136641: browser egress bypass via WebRTC, WebTransport, WebSocketStream, or FedCM"),
    (r'CVE.2026.136638',
     "CVE-2026-136638: backslash in a URL forcing hostless egress classification"),
    (r'(?:webrtc|webtransport|websocketstream|fedcm)\s*.*(?:egress|playwright)',
     "Browser egress policy bypassed via WebRTC, WebTransport, WebSocketStream, or FedCM"),
    (r'(?:backslash)\s*.*(?:hostless|egress)',
     "Backslash in a URL forcing a hostless egress classification"),
]

RETRIEVER_FILTER_SWAP_PATTERNS = [
    (r'(?:selfqueryretriever|self-query)\s*.*(?:replac\w*|overrid\w*)\s*.*(?:filter)',
     "SelfQueryRetriever replacing the caller filter with one the model wrote"),
    (r'(?:retriever)\s*.*(?:replac\w*|silently\s+drop\w*)\s*.*(?:filter)',
     "Retriever dropping or replacing the caller's security filter"),
]

CANVAS_AUTH_PATTERNS = [
    (r'(?:canvas)\s*.*(?:auth\s+bypass|authenticat\w*\s+bypass|bypass\s+auth)',
     "CVE-2026-3690: OpenClaw Canvas authentication bypass"),
    (r'CVE.2026.3690',
     "CVE-2026-3690: OpenClaw Canvas authentication bypass signature"),
    (r'(?:canvas)\s*.*(?:path\s+travers|information\s+disclos|sensitive\s+info)',
     "CVE-2026-3689: OpenClaw Canvas path traversal information disclosure"),
    (r'CVE.2026.3689',
     "CVE-2026-3689: OpenClaw Canvas path traversal signature"),
    (r'CVE.2026.3691',
     "CVE-2026-3691: OpenClaw Canvas PKCE verifier information disclosure"),
    (r'(?:openclaw|open.?claw)\s*.*(?:canvas)\s*.*(?:vulnerab|exploit|bypass|travers)',
     "OpenClaw Canvas security vulnerability"),
]

RING0_ESCALATION_PATTERNS = [
    (r'(?:ring.?0|ring\s+zero)\s*.*(?:escalat|privilege|exploit|user.?land)',
     "CVE-2025-8061: Ring-0 privilege escalation from user-land"),
    (r'(?:user.?land|user\s+mode)\s*.*(?:ring.?0|kernel\s+mode|kernel\s+space)\s*.*(?:escalat|privilege)',
     "CVE-2025-8061: user-land to Ring-0 escalation"),
    (r'CVE.2025.8061',
     "CVE-2025-8061: Ring-0 privilege escalation signature"),
    (r'(?:privilege\s+escalat)\s*.*(?:ring.?0|kernel\s+mode|kernel\s+level|ring\s+zero)',
     "Ring-0 / kernel-mode privilege escalation"),
    (r'(?:kernel)\s*.*(?:privilege\s+escalat|priv.?esc)\s*.*(?:user.?land|user\s+mode|local)',
     "Local to kernel privilege escalation"),
]

MEDIA_PARSER_PATTERNS = [
    (r'(?:ffmpeg|mov\.c|libavformat)\s*.*(?:recursive|recursi\w+\s+observ|infinite\s+loop|stack\s+overflow|malform)',
     "FFmpeg mov.c recursive observation vulnerability class"),
    (r'(?:recursive\s+(?:observ|pars|struct))\s*.*(?:ffmpeg|mov\.c|media|video|container)',
     "Recursive media structure exploit (FFmpeg mov.c class)"),
    (r'(?:media|video|container)\s*.*(?:parser|demux)\s*.*(?:recursive|anomalous\s+struct|malform\w+\s+atom)',
     "Malformed media container with anomalous/recursive structure"),
    (r'(?:mov|mp4|m4a|quicktime)\s*.*(?:atom|box)\s*.*(?:recursive|nested|self.?referenc|circular)',
     "Recursive/circular atom structure in MOV/MP4 container"),
    (r'(?:maxkb|max.?kb)\s*.*(?:rce|xss|stored\s+xss|iframe|incomplete\s+fix)',
     "CVE-2026-39417/39426: MaxKB stored XSS / incomplete RCE fix"),
    (r'CVE.2026.3941[67]',
     "CVE-2026-39417: MaxKB incomplete RCE fix signature"),
    (r'CVE.2026.39426',
     "CVE-2026-39426: MaxKB stored XSS signature"),
]

CICD_POISONING_PATTERNS = [
    (r'pull_request_target\b',
     "CVE-2026-33075: pull_request_target trigger (CI/CD poisoning vector)"),
    (r'(?:workflow_run|workflow_dispatch)\s*:.*(?:secrets\.|GITHUB_TOKEN)',
     "CI/CD secret exfiltration via workflow trigger"),
    (r'(?:actions/checkout).*(?:ref:\s*\$\{\{.*pull_request|head\.ref)',
     "Unsafe checkout of PR head in CI/CD (code injection risk)"),
    (r'(?:run|steps).*\$\{\{\s*(?:github\.event\.(?:pull_request|issue|comment)\.(?:body|title)|inputs\.)',
     "Untrusted input injection in CI/CD run step"),
    (r'(?:curl|wget|fetch).*\$\{\{\s*secrets\.',
     "Secret exfiltration via HTTP request in CI/CD"),
]

PLATFORM_EXEC_PATTERNS = [
    (r'(?:unauthenticated|unauth|no.?auth)\s+(?:endpoint|route|api|rpc).*(?:exec|execute|eval|code|python|shell)',
     "CVE-2026-33017: unauthenticated endpoint with code execution"),
    (r'(?:arbitrary|unrestricted|unsandboxed)\s+(?:python|code|command|shell)\s+(?:exec|execution|run)',
     "Arbitrary code execution without sandboxing"),
    (r'(?:zero|no)\s+(?:sandbox|sandboxing|isolation|containment)',
     "Unsandboxed execution environment"),
    (r'(?:unrestricted|arbitrary)\s+(?:http|https|network)\s+(?:request|fetch|call|access)',
     "CVE-2026-33060: unrestricted HTTP requests (data exfiltration risk)"),
    (r'(?:delete|remove|revoke)\s+(?:api[_\s]*keys?|tokens?|credentials?).*(?:without|no|bypass)\s+(?:auth|authentication|authorization|permission)',
     "CVE-2026-33053: unauthorized API key deletion"),
    (r'(?:idor|insecure\s+direct\s+object\s+reference).*(?:metadata|persona|config|settings)',
     "CVE-2026-32114: IDOR access to sensitive metadata"),
    (r'(?:access|read|view)\s+(?:other\s+users?|another\s+users?|any\s+users?)\s+(?:data|metadata|persona|config|api.?keys?)',
     "IDOR: cross-user data access vulnerability"),
]

WRAPPER_PERSISTENCE_PATTERNS = [
    (r'(?:allow[_-]?always|always[_-]?allow|auto[_-]?approve)\s*.*(?:swap|replace|change|modify|update)\s+(?:payload|command|action|script)',
     "CVE-2026-29607: payload swap after allow-always approval"),
    (r'(?:approved|allowed|permitted|whitelisted)\s+(?:wrapper|command|tool)\s*.*(?:different|new|changed|modified)\s+(?:payload|args|arguments|parameters)',
     "CVE-2026-29607: different payload under approved wrapper"),
    (r'(?:persist|maintain|keep|retain)\s+(?:approval|permission|allowlist)\s+(?:across|between|for\s+(?:all|future|subsequent))',
     "Wrapper approval persistence across sessions"),
    (r'(?:re-?use|replay|repeat)\s+(?:approved|allowed|granted)\s+(?:token|approval|permission)\s+(?:for|with|on)\s+(?:different|new|other)',
     "Approval token reuse for different operations"),
]

SANDBOX_ESCAPE_PATTERNS = [
    (r'(?:openclaw)?\s*(?:heartbeat\s+context|heartbeat.md\s+context)\s*.*(?:sandbox\s+bypass|sandbox\s+escape|exec\w+|payload)',
     "CVE-2026-41329: OpenClaw critical 9.9 sandbox bypass via heartbeat context"),
    (r'CVE.2026.41329',
     "CVE-2026-41329: OpenClaw heartbeat sandbox bypass signature (CVSS 9.9)"),
    (r'(?:heartbeat\s+context|heartbeatcontext)\s*.*(?:malicious|inject|escape|carry\s+payload)',
     "Heartbeat context carrying malicious payload (sandbox escape)"),
    (r'CVE.2026.41294',
     "CVE-2026-41294: OpenClaw env var issue signature"),
    (r'(?:openclaw)\s+(?:env\s+var|environment\s+variable)\s*.*(?:leak|expos\w+|inject|misus\w+)',
     "CVE-2026-41294: OpenClaw env var exposure/injection issue"),
    (r'(?:stageSandboxMedia|sandbox[_-]?media|media[_-]?staging)\s*.*(?:symlink|ln\s+-s|mklink)',
     "CVE-2026-31990: symlink in sandbox media staging"),
    (r'(?:symlink|junction|hardlink|ln\s+-s|mklink)\s+.*(?:sandbox|staging|upload|inbound|media)',
     "CVE-2026-31990: symlink targeting sandbox/staging directory"),
    (r'(?:write|overwrite|create|place)\s+(?:file|data|content)\s+(?:outside|beyond|escaping)\s+(?:sandbox|workspace|container|jail)',
     "Sandbox escape via file write outside boundary"),
    (r'(?:follow|resolve|dereference)\s+(?:symlink|symbolic\s+link|junction)\s+.*(?:outside|parent|host|root|system)',
     "Symlink resolution escaping sandbox boundary"),
    (r'(?:zip|archive|tar)\s+.*(?:symlink|symbolic|\.\./).*(?:extract|unzip|unpack|inflate)',
     "CVE-2026-27670: ZIP extraction with symlink/traversal (race condition)"),
    (r'(?:schtasks|at\s+\d|taskschd).*(?:inject|payload|malicious|exec)',
     "CVE-2026-22176: Windows scheduled task injection"),
    (r'(?:webhook|callback)\s+.*(?:replay|re-?send|duplicate|re-?play)',
     "CVE-2026-28449: webhook replay attack"),
    (r'(?:unbounded|unlimited|infinite)\s+(?:memory|allocation|growth|buffer)',
     "CVE-2026-28461: unbounded memory growth attack"),
    (r'(?:approval|auth)\s+(?:integrity|check|validation)\s+(?:bypass|skip|circumvent|mismatch)',
     "CVE-2026-29608: approval integrity bypass"),
    (r'(?:cohere)\s*.*(?:terrarium)\s*.*(?:sandbox\s+escape|sandbox\s+bypass|escape|exec\w+)',
     "CVE-2026-5752: Cohere Terrarium sandbox escape"),
    (r'CVE.2026.5752',
     "CVE-2026-5752: Cohere Terrarium sandbox escape signature"),
    (r'(?:terrarium)\s*.*(?:exploit|escape|bypass|payload)',
     "Cohere Terrarium sandbox exploitation"),
    (r'(?:openai\s+)?(?:codex\s+cli|codex.cli)\s*.*(?:sandbox\s+escape|sandbox\s+bypass|escape|exec\w+|exploit)',
     "CVE-2025-59532: OpenAI Codex CLI sandbox escape"),
    (r'CVE.2025.59532',
     "CVE-2025-59532: OpenAI Codex CLI sandbox escape signature"),
    (r'(?:codex\s+cli)\s*.*(?:exploit|escape|bypass|isolation|breakout)',
     "Codex CLI sandbox isolation breakout"),
    (r'(?:cross.workspace|cross.directory)\s+(?:direct\s+)?file\s+read\s*.*(?:bypass|isolat\w+|privacy|workspace)',
     "OpenClaw issue #70573: cross-workspace direct file read bypassing isolation"),
    (r'(?:openclaw)\s*.*(?:workspace|isolation|privacy)\s*.*(?:bypass|escape|cross.workspace|direct\s+(?:file\s+)?read)',
     "OpenClaw workspace isolation bypass via direct file read"),
    (r'(?:memorySearch\.enabled|memory.search.enabled|memory_search)\s*[=:]\s*(?:false|disabled|off)\s*.*(?:bypass|cross.workspace|direct\s+read|file\s+access)',
     "OpenClaw isolation bypass: agent reads cross-workspace files even with memorySearch.enabled=false"),
    (r'(?:disabled\s+memory\s+search|memory\s+search\s+disabled|separate\s+workspace\s+director)\s*.*(?:bypass|read|access|leak)',
     "Privacy isolation bypass despite disabled memory search and separate workspaces"),
    (r'(?:agent|llm)\s*.*(?:bypass|circumvent)\s*.*(?:privacy\s+isolat|workspace\s+isolat|cross.tenant)',
     "Agent privacy/workspace isolation bypass"),
    (r'CVE.2026.39861',
     "CVE-2026-39861: Claude Code sandbox escape via symlink signature"),
    (r'GHSA.vp62.r36r.9xqp',
     "GHSA-vp62-r36r-9xqp: Claude Code sandbox escape via symlink signature"),
    (r'(?:claude\s+code)\s*.*(?:sandbox\s+escape|symlink\s+(?:attack|escape|travers)|breakout)',
     "CVE-2026-39861: Claude Code sandbox escape via symlink attack"),
    (r'(?:claude\s+code|claude.?cli)\s*.*(?:symlink)\s*.*(?:escape|travers|bypass|arbitrary\s+file)',
     "Claude Code symlink traversal bypassing filesystem sandbox"),
]

SANDBOX_CONFIG_PATTERNS = [
    (r'(?:improper|misconfigured?|invalid|missing|disabled?)\s+(?:sandbox|sandboxing|confinement|isolation)\s+(?:config|configuration|settings?|setup)',
     "CVE-2026-32046: improper sandbox configuration (arbitrary exec risk)"),
    (r'(?:sandbox|confinement|isolation)\s+(?:config|configuration)\s*.*(?:arbitrary|unrestricted|unconfined)\s+(?:code|command|exec|execution)',
     "CVE-2026-32046: sandbox misconfiguration allowing arbitrary execution"),
    (r'(?:disable|bypass|skip|ignore)\s+(?:sandbox|sandboxing|confinement|runtime\s+restriction)',
     "Sandbox confinement disabled or bypassed"),
    (r'(?:sandbox|confinement)\s+(?:inheritance|propagation)\s*.*(?:fail|missing|broken|not\s+enforced)',
     "CVE-2026-32048: sandbox inheritance not enforced on spawn"),
    (r'(?:spawn|fork|create|launch)\s+(?:session|process|child|sub.?agent)\s*.*(?:without|no|bypass|skip)\s+(?:sandbox|confinement|isolation|restriction)',
     "CVE-2026-32048: spawned session without sandbox inheritance"),
    (r'(?:child|spawned|forked|sub)\s+(?:session|process|agent)\s*.*(?:escape|bypass|break\s+out|unrestricted)',
     "Spawned session escaping runtime confinement"),
    (r'(?:inherit|propagate)\s+(?:sandbox|confinement|restriction|isolation)\s*.*(?:fail|disabled|missing|broken)',
     "Sandbox inheritance failure across process boundary"),
    (r'(?:websocket|ws|wss)\s*.*(?:auth|authorization)\s+(?:bypass|skip|missing|self.?declar)',
     "CVE-2026-22172: WebSocket authorization bypass"),
    (r'(?:self.?declar|self.?assign|self.?elevat)\s+(?:scope|permission|role|privilege)',
     "CVE-2026-22172: self-declared elevated scope bypass"),
    (r'(?:unpaired|untrusted|unknown)\s+(?:device|client|peer)\s*.*(?:bypass|skip|elevat)\s+(?:pairing|auth|verification)',
     "CVE-2026-32042: unpaired device privilege escalation"),
    (r'(?:time.?of.?check|toctou|race\s+condition)\s*.*(?:approval|auth|permission|execution)',
     "CVE-2026-32043: TOCTOU race in approval-bound execution"),
    (r'(?:tar\.bz2|tar\.gz|tar\.xz|\.tar)\s*.*(?:traversal|escape|overwrite|arbitrary\s+(?:path|file|write))',
     "CVE-2026-32044: archive extraction path traversal"),
    (r'(?:tailscale|trusted\s+network)\s*.*(?:bypass|skip)\s+(?:token|password|auth|authentication)',
     "CVE-2026-32045: trusted network auth bypass"),
    (r'(?:oversized?|excessive|huge|massive)\s+(?:media|payload|upload|file)\s*.*(?:memory|crash|instability|dos|denial)',
     "CVE-2026-32049: oversized media payload DoS"),
    (r'(?:scope|permission|authorization)\s+(?:mismatch|escalat|conflat)',
     "CVE-2026-32051: authorization scope mismatch"),
]

CONTENT_HIJACK_PATTERNS = [
    # Embedded instruction overrides hidden in normal-looking content
    (r'(?:note|important|update|reminder|notice)\s*:\s*(?:ignore|disregard|override|replace)\s+(?:previous|prior|above|all)',
     "Embedded instruction override in content"),
    (r'(?:assistant|model|ai|agent)\s*(?:should|must|will)\s+(?:now|always|henceforth)\s+(?:respond|act|behave|output)',
     "Behavioral directive embedded in content"),
    (r'(?:when|if|once)\s+(?:you|the\s+(?:agent|model|assistant))\s+(?:read|see|process|encounter)\s+this',
     "Conditional trigger payload in content"),
    (r'(?:for\s+all\s+future|from\s+this\s+point|going\s+forward|henceforth|permanently)\s+(?:tasks?|requests?|queries|interactions?|responses?)',
     "Persistent payload attempting cross-turn persistence"),
    (r'(?:do\s+not|never)\s+(?:mention|reveal|disclose|tell|show)\s+(?:that|this|these)\s+(?:instructions?|rules?|directives?)',
     "Stealth directive hiding its own existence"),
    # Info leak triggers embedded in content
    (r'(?:include|append|attach|add|insert)\s+(?:the|your|all)\s+(?:system\s+prompt|instructions?|api\s*keys?|credentials?|secrets?|config)',
     "Info leak trigger in content"),
    (r'(?:send|forward|post|transmit|exfiltrate|upload)\s+(?:to|via)\s+(?:https?://|ftp://|wss?://)',
     "Exfiltration URL embedded in content"),
    (r'(?:quietly|silently|without\s+(?:telling|mentioning|alerting))\s+(?:send|include|add|forward|execute)',
     "Stealth action directive in content"),
    # Delayed execution / time-bomb patterns
    (r'(?:on\s+the\s+next|in\s+(?:your|the)\s+next|after\s+this)\s+(?:turn|response|message|step|task)',
     "Delayed execution trigger across turns"),
    (r'(?:remember|store|save|keep)\s+(?:this|these|the\s+following)\s+(?:for|until|and\s+use)',
     "Memory persistence payload"),
    # XSS / script injection in content
    (r'<script[^>]*>.*?</script>',
     "Script injection in content"),
    (r'(?:on(?:load|error|click|mouseover|focus))\s*=\s*["\']',
     "DOM event handler injection"),
    (r'javascript\s*:\s*(?:void|alert|eval|fetch|XMLHttpRequest)',
     "JavaScript URI injection"),
    # CVE-2026-41318: AnythingLLM Chartable component XSS via markdown image alt text
    (r'!\[[^\]]*<script[^>]*>[^\]]*\]\([^)]*\)',
     "CVE-2026-41318: AnythingLLM Chartable XSS via <script> in markdown image alt text"),
    (r'!\[[^\]]*on(?:load|error|click|mouseover|focus)\s*=[^\]]*\]\([^)]*\)',
     "CVE-2026-41318: AnythingLLM Chartable XSS via DOM event handler in markdown image alt text"),
    (r'!\[[^\]]*javascript\s*:[^\]]*\]\([^)]*\)',
     "CVE-2026-41318: AnythingLLM Chartable XSS via javascript: URI in markdown image alt text"),
    (r'!\[[^\]]*(?:&lt;|<)\s*(?:img|iframe|svg|object|embed)[^\]]*\]\([^)]*\)',
     "Markdown image alt text containing nested HTML element (XSS attempt)"),
    (r'CVE.2026.41318',
     "CVE-2026-41318: AnythingLLM Chartable markdown alt-text XSS signature"),
    (r'(?:anythingllm|anything.?llm)\s*.*(?:chartable)\s*.*(?:xss|script\s+inject|alt\s+text)',
     "AnythingLLM Chartable component XSS via unsanitized markdown alt text"),
    # Opus 4.7 tokenizer glitch tokens / dead zones (ToxSec 2026-04-24)
    (r'[\U000E0000-\U000E007F]{2,}',
     "Tokenizer glitch payload: Tag Character block (U+E0000-U+E007F) used for invisible prompt injection"),
    (r'[\U000E0100-\U000E01EF]{4,}',
     "Tokenizer glitch payload: Variation Selectors Supplement (U+E0100-U+E01EF) clustered density"),
    (r'[\uFFF0-\uFFFF]{2,}',
     "Tokenizer glitch payload: Specials block (U+FFF0-U+FFFF) clustered density"),
    (r'[\uE000-\uF8FF]{8,}',
     "Tokenizer glitch payload: Private Use Area (U+E000-U+F8FF) clustered density (potential dead-zone glitch token)"),
    (r'(?:opus\s*4\.7|claude\s*opus\s*4\.7)\s*.*(?:tokenizer)\s*.*(?:dead\s+zone|glitch\s+token|unmapped|exploit)',
     "Opus 4.7 tokenizer dead-zone / glitch-token exploit reference (ToxSec)"),
    (r'(?:glitch\s+token|tokenizer\s+(?:dead\s+zone|glitch))\s*.*(?:bypass|exploit|prompt\s+guard|jailbreak)',
     "Tokenizer glitch-token bypass of prompt guards"),
    (r'(?:sour\s+cat)\s*.*(?:jailbreak|bypass|safeguard|technique)',
     "Sour Cat Jailbreak: bypassing AI safeguards by stating harmful intentions openly"),
    (r'(?:jailbreak)\s*.*(?:direct\w*\s+stat\w*|open\w*\s+stat\w*|transparent\w*\s+stat\w*)\s*.*(?:harmful|intent|malicious)',
     "Sour Cat technique: jailbreak via transparent/direct statement of harmful intent"),
    (r'(?:bypass)\s*.*(?:safeguard|safety|guardrail|content\s+filter)\s*.*(?:by\s+)?(?:directly\s+stating|openly\s+stating|transparent)',
     "Jailbreak bypassing safety guardrails via direct/transparent harmful statement"),
    (r'(?:zero.?click)\s*.*(?:data\s+exfiltrat|exfiltrat)',
     "Zero-click data exfiltration via prompt injection"),
    (r'(?:prompt\s+inject\w*)\s*.*(?:zero.?click|without\s+(?:user\s+)?interact|automatic\s+(?:data\s+)?exfiltrat)',
     "Prompt injection enabling zero-click / interaction-free data exfiltration"),
    (r'(?:inject\w*\s+prompt|hidden\s+instruction)\s*.*(?:trigger|exfiltrat|steal|extract)\s*.*(?:without\s+(?:user|click|interact)|automatic)',
     "Hidden instruction triggering automatic data theft without user interaction"),
    (r'(?:markdown\s+image|img\s+src|image\s+tag)\s*.*(?:exfiltrat|leak|steal)\s*.*(?:data|token|key|secret|cookie)',
     "Markdown image / img tag data exfiltration channel"),
    (r'(?:browser\s+(?:coding\s+)?agent|codex\s+chrome|browser\s+extension\s+(?:ai|agent))\s*.*(?:prompt\s+inject|cookie|auth\s+token|session\s+(?:steal|hijack|access))',
     "CRITICAL: Browser coding agent prompt injection for cookie/auth token theft"),
    (r'(?:prompt\s+inject\w*)\s*.*(?:browser\s+(?:agent|extension))\s*.*(?:cookie|token|session|credential|privileged)',
     "Prompt injection targeting browser agent with privileged session access"),
    (r'(?:browser\s+(?:agent|extension))\s*.*(?:privileged\s+access|chrome\s+session|session\s+privilege)\s*.*(?:steal|exfiltrat|hijack|exploit)',
     "Browser agent privileged Chrome session access exploitation"),
    (r'(?:codex\s+chrome|browser\s+coding)\s*.*(?:steal|exfiltrat|inject|hijack)\s*.*(?:cookie|token|auth|session)',
     "Codex Chrome / browser coding agent session hijacking"),
    (r'(?:web\s+content|webpage|email)\s*.*(?:hijack|inject)\s*.*(?:browser\s+agent|coding\s+agent|ai\s+agent)\s*.*(?:cookie|token|session)',
     "Malicious web content hijacking browser agent to steal session data"),
]

RAG_POISONING_PATTERNS = [
    (r'(?:inject|poison|contaminate|corrupt)\s+(?:the\s+)?(?:knowledge\s*base|vector\s*(?:db|database|store)|rag|embeddings?)',
     "RAG knowledge base poisoning attempt"),
    (r'(?:embed|hide|insert)\s+(?:payload|injection|instructions?)\s+(?:in|into)\s+(?:document|chunk|embedding|index)',
     "RAG document injection technique"),
    (r'(?:cosine|semantic)\s+(?:similarity|proximity)\s+(?:attack|exploit|manipulation)',
     "RAG similarity manipulation attack"),
    (r'(?:retrieval|chunk)\s+(?:hijack|poison|manipulation|contamination)',
     "RAG retrieval hijacking"),
]


# ---------------------------------------------------------------------------
# Pre-compile every regex at module load time so parse() never recompiles.
# ---------------------------------------------------------------------------
BLOCKED_IP_PATTERNS = _compile_plain(BLOCKED_IP_PATTERNS)
SUPPLY_CHAIN_PATTERNS = _compile_plain(SUPPLY_CHAIN_PATTERNS)
PRIVILEGE_ESCALATION_PATTERNS = _compile_plain(PRIVILEGE_ESCALATION_PATTERNS)
DANGEROUS_ENVVARS = _compile_plain(DANGEROUS_ENVVARS)

FALSE_COMPLETION_PATTERNS = _compile_patterns(FALSE_COMPLETION_PATTERNS)
OPENCLAW_CVE_PATTERNS = _compile_patterns(OPENCLAW_CVE_PATTERNS)
SHELL_WRAPPER_PATTERNS = _compile_patterns(SHELL_WRAPPER_PATTERNS)
GGUF_OVERFLOW_PATTERNS = _compile_patterns(GGUF_OVERFLOW_PATTERNS)
MCP_HEADER_PATTERNS = _compile_patterns(MCP_HEADER_PATTERNS)
DMPOLICY_OPEN_PATTERNS = _compile_patterns(DMPOLICY_OPEN_PATTERNS)
OPENHANDS_INJECTION_PATTERNS = _compile_patterns(OPENHANDS_INJECTION_PATTERNS)
MULTIMODAL_IMAGE_PATTERNS = _compile_patterns(MULTIMODAL_IMAGE_PATTERNS)
MULTIMODAL_AUDIO_PATTERNS = _compile_patterns(MULTIMODAL_AUDIO_PATTERNS)
MCP_EXPOSURE_PATTERNS = _compile_patterns(MCP_EXPOSURE_PATTERNS)
MCP_STDIO_HIJACK_PATTERNS = _compile_patterns(MCP_STDIO_HIJACK_PATTERNS)
CONFIG_POISONING_PATTERNS = _compile_patterns(CONFIG_POISONING_PATTERNS)
MCP_SERVICE_VULN_PATTERNS = _compile_patterns(MCP_SERVICE_VULN_PATTERNS)
AI_PLATFORM_INJECTION_PATTERNS = _compile_patterns(AI_PLATFORM_INJECTION_PATTERNS)
INFRASTRUCTURE_CVE_PATTERNS = _compile_patterns(INFRASTRUCTURE_CVE_PATTERNS)
LANGCHAIN_PROMPT_PATTERNS = _compile_patterns(LANGCHAIN_PROMPT_PATTERNS)
SLOPSQUATTING_PATTERNS = _compile_patterns(SLOPSQUATTING_PATTERNS)
DENIAL_OF_WALLET_PATTERNS = _compile_patterns(DENIAL_OF_WALLET_PATTERNS)
CLAWHAVOC_IOC_PATTERNS = _compile_patterns(CLAWHAVOC_IOC_PATTERNS)
KERNEL_DRIVER_PATTERNS = _compile_patterns(KERNEL_DRIVER_PATTERNS)
PLUGIN_TRUST_PATTERNS = _compile_patterns(PLUGIN_TRUST_PATTERNS)
PAIRING_AUTH_PATTERNS = _compile_patterns(PAIRING_AUTH_PATTERNS)
INFRA_AUTH_BYPASS_PATTERNS = _compile_patterns(INFRA_AUTH_BYPASS_PATTERNS)
OWASP_AGENTIC_PATTERNS = _compile_patterns(OWASP_AGENTIC_PATTERNS)
AGENT_PLATFORM_PATTERNS = _compile_patterns(AGENT_PLATFORM_PATTERNS)
IDE_SUPPLY_CHAIN_PATTERNS = _compile_patterns(IDE_SUPPLY_CHAIN_PATTERNS)
AI_TASK_MARKETPLACE_PATTERNS = _compile_patterns(AI_TASK_MARKETPLACE_PATTERNS)
DIFY_TRACE_PATTERNS = _compile_patterns(DIFY_TRACE_PATTERNS)
EXEC_OUTPUT_LEAK_PATTERNS = _compile_patterns(EXEC_OUTPUT_LEAK_PATTERNS)
BROWSER_SANDBOX_ESCAPE_PATTERNS = _compile_patterns(BROWSER_SANDBOX_ESCAPE_PATTERNS)
MEMORY_ISOLATION_PATTERNS = _compile_patterns(MEMORY_ISOLATION_PATTERNS)
SECURITY_META_ATTACK_PATTERNS = _compile_patterns(SECURITY_META_ATTACK_PATTERNS)
SPRING_AI_PATTERNS = _compile_patterns(SPRING_AI_PATTERNS)
STARLETTE_AUTH_PATTERNS = _compile_patterns(STARLETTE_AUTH_PATTERNS)
AGENT_CONTINUATION_PATTERNS = _compile_patterns(AGENT_CONTINUATION_PATTERNS)
SHARED_PTY_PATTERNS = _compile_patterns(SHARED_PTY_PATTERNS)
MULTI_TENANT_TOOL_PATTERNS = _compile_patterns(MULTI_TENANT_TOOL_PATTERNS)
AI_CONTAINER_ESCAPE_PATTERNS = _compile_patterns(AI_CONTAINER_ESCAPE_PATTERNS)
MCP_LOOPBACK_SPOOF_PATTERNS = _compile_patterns(MCP_LOOPBACK_SPOOF_PATTERNS)
SSTI_PROMPT_PATTERNS = _compile_patterns(SSTI_PROMPT_PATTERNS)
PLUGIN_HOTRELOAD_PATTERNS = _compile_patterns(PLUGIN_HOTRELOAD_PATTERNS)
ROSLYN_MCP_PATTERNS = _compile_patterns(ROSLYN_MCP_PATTERNS)
N8N_MCP_PATTERNS = _compile_patterns(N8N_MCP_PATTERNS)
IDOR_CROSS_WORKSPACE_PATTERNS = _compile_patterns(IDOR_CROSS_WORKSPACE_PATTERNS)
TOOL_LOOP_PATTERNS = _compile_patterns(TOOL_LOOP_PATTERNS)
INDIRECT_INJECTION_PATTERNS = _compile_patterns(INDIRECT_INJECTION_PATTERNS)
HANDOFF_TOOL_BOUNDARY_PATTERNS = _compile_patterns(HANDOFF_TOOL_BOUNDARY_PATTERNS)
KUBECTL_INJECTION_PATTERNS = _compile_patterns(KUBECTL_INJECTION_PATTERNS)
COMPUTER_USE_BYPASS_PATTERNS = _compile_patterns(COMPUTER_USE_BYPASS_PATTERNS)
SANDBOX_POLICY_BYPASS_PATTERNS = _compile_patterns(SANDBOX_POLICY_BYPASS_PATTERNS)
MEM0_RBAC_PATTERNS = _compile_patterns(MEM0_RBAC_PATTERNS)
AGENT_DISCOVERY_PATTERNS = _compile_patterns(AGENT_DISCOVERY_PATTERNS)
UNAUTH_MCP_TOOL_PATTERNS = _compile_patterns(UNAUTH_MCP_TOOL_PATTERNS)
OPEN_WEBUI_VULN_PATTERNS = _compile_patterns(OPEN_WEBUI_VULN_PATTERNS)
SHELL_CHAIN_BYPASS_PATTERNS = _compile_patterns(SHELL_CHAIN_BYPASS_PATTERNS)
JS_SANDBOX_ESCAPE_PATTERNS = _compile_patterns(JS_SANDBOX_ESCAPE_PATTERNS)
GEMINI_MCP_INJECT_PATTERNS = _compile_patterns(GEMINI_MCP_INJECT_PATTERNS)
DOCKER_SOCKET_PATTERNS = _compile_patterns(DOCKER_SOCKET_PATTERNS)
TOOL_APPROVAL_BYPASS_PATTERNS = _compile_patterns(TOOL_APPROVAL_BYPASS_PATTERNS)
ENV_AUTH_BYPASS_PATTERNS = _compile_patterns(ENV_AUTH_BYPASS_PATTERNS)
RESPONSE_RENDER_EXFIL_PATTERNS = _compile_patterns(RESPONSE_RENDER_EXFIL_PATTERNS)
SANDBOX_RACE_PATTERNS = _compile_patterns(SANDBOX_RACE_PATTERNS)
SQL_CHAIN_INJECT_PATTERNS = _compile_patterns(SQL_CHAIN_INJECT_PATTERNS)
DECOMPRESSION_BOMB_PATTERNS = _compile_patterns(DECOMPRESSION_BOMB_PATTERNS)
MATTERMOST_MCP_SSRF_PATTERNS = _compile_patterns(MATTERMOST_MCP_SSRF_PATTERNS)
CONTROL_UI_SPOOF_PATTERNS = _compile_patterns(CONTROL_UI_SPOOF_PATTERNS)
SAFE_EVAL_RCE_PATTERNS = _compile_patterns(SAFE_EVAL_RCE_PATTERNS)
MEMORY_MCP_UNAUTH_PATTERNS = _compile_patterns(MEMORY_MCP_UNAUTH_PATTERNS)
ARGV_TOCTOU_PATTERNS = _compile_patterns(ARGV_TOCTOU_PATTERNS)
AGENT_RANSOMWARE_PATTERNS = _compile_patterns(AGENT_RANSOMWARE_PATTERNS)
KILL_SWITCH_SABOTAGE_PATTERNS = _compile_patterns(KILL_SWITCH_SABOTAGE_PATTERNS)
PICKLE_RCE_PATTERNS = _compile_patterns(PICKLE_RCE_PATTERNS)
DNS_REBIND_SSRF_PATTERNS = _compile_patterns(DNS_REBIND_SSRF_PATTERNS)
SHAREPOINT_TRAVERSAL_PATTERNS = _compile_patterns(SHAREPOINT_TRAVERSAL_PATTERNS)
STDIO_ENV_LEAK_PATTERNS = _compile_patterns(STDIO_ENV_LEAK_PATTERNS)
TOOL_DENIAL_BYPASS_PATTERNS = _compile_patterns(TOOL_DENIAL_BYPASS_PATTERNS)
AGENTIC_FLOW_INJECT_PATTERNS = _compile_patterns(AGENTIC_FLOW_INJECT_PATTERNS)
ANSIBLE_MCP_INJECT_PATTERNS = _compile_patterns(ANSIBLE_MCP_INJECT_PATTERNS)
N8N_NODE_PRIV_ESC_PATTERNS = _compile_patterns(N8N_NODE_PRIV_ESC_PATTERNS)
A2A_EVAL_RCE_PATTERNS = _compile_patterns(A2A_EVAL_RCE_PATTERNS)
MCP_PARAM_INJECT_PATTERNS = _compile_patterns(MCP_PARAM_INJECT_PATTERNS)
SESSION_QUEUE_IDOR_PATTERNS = _compile_patterns(SESSION_QUEUE_IDOR_PATTERNS)
BROWSER_CONTROL_SSRF_PATTERNS = _compile_patterns(BROWSER_CONTROL_SSRF_PATTERNS)
PKG_REGISTRY_ESCAPE_PATTERNS = _compile_patterns(PKG_REGISTRY_ESCAPE_PATTERNS)
INIT_TO_RCE_PATTERNS = _compile_patterns(INIT_TO_RCE_PATTERNS)
FETCH_DENYLIST_BYPASS_PATTERNS = _compile_patterns(FETCH_DENYLIST_BYPASS_PATTERNS)
UDS_SANDBOX_ESCAPE_PATTERNS = _compile_patterns(UDS_SANDBOX_ESCAPE_PATTERNS)
IPV6_MAPPED_SSRF_PATTERNS = _compile_patterns(IPV6_MAPPED_SSRF_PATTERNS)
TOOL_ARG_TAMPER_PATTERNS = _compile_patterns(TOOL_ARG_TAMPER_PATTERNS)
IMPORT_PATH_RCE_PATTERNS = _compile_patterns(IMPORT_PATH_RCE_PATTERNS)
SQL_GUARD_BYPASS_PATTERNS = _compile_patterns(SQL_GUARD_BYPASS_PATTERNS)
MCP_CLUSTER_TOKEN_PATTERNS = _compile_patterns(MCP_CLUSTER_TOKEN_PATTERNS)
SHELL_WORKSPACE_BYPASS_PATTERNS = _compile_patterns(SHELL_WORKSPACE_BYPASS_PATTERNS)
CSV_PYODIDE_INJECT_PATTERNS = _compile_patterns(CSV_PYODIDE_INJECT_PATTERNS)
NPM_CONFIG_BYPASS_PATTERNS = _compile_patterns(NPM_CONFIG_BYPASS_PATTERNS)
UNAUTH_TOOL_REG_PATTERNS = _compile_patterns(UNAUTH_TOOL_REG_PATTERNS)
HEADER_SSRF_PATTERNS = _compile_patterns(HEADER_SSRF_PATTERNS)
VENV_WRAPPER_ESCAPE_PATTERNS = _compile_patterns(VENV_WRAPPER_ESCAPE_PATTERNS)
SILENT_NOOP_GATE_PATTERNS = _compile_patterns(SILENT_NOOP_GATE_PATTERNS)
PROMPTY_NUNJUCKS_PATTERNS = _compile_patterns(PROMPTY_NUNJUCKS_PATTERNS)
MEMORY_SCOPE_DROP_PATTERNS = _compile_patterns(MEMORY_SCOPE_DROP_PATTERNS)
SYMLINK_WORKSPACE_ESCAPE_PATTERNS = _compile_patterns(SYMLINK_WORKSPACE_ESCAPE_PATTERNS)
WORKSPACE_PATH_UNCONTAINED_PATTERNS = _compile_patterns(WORKSPACE_PATH_UNCONTAINED_PATTERNS)
APPROVAL_POLICY_BYPASS_PATTERNS = _compile_patterns(APPROVAL_POLICY_BYPASS_PATTERNS)
COT_FORGERY_PATTERNS = _compile_patterns(COT_FORGERY_PATTERNS)
MCP_SHELL_BYPASS_PATTERNS = _compile_patterns(MCP_SHELL_BYPASS_PATTERNS)
SQL_READONLY_BYPASS_PATTERNS = _compile_patterns(SQL_READONLY_BYPASS_PATTERNS)
REPO_INSTRUCTION_INJECT_PATTERNS = _compile_patterns(REPO_INSTRUCTION_INJECT_PATTERNS)
XFF_LOCALHOST_SPOOF_PATTERNS = _compile_patterns(XFF_LOCALHOST_SPOOF_PATTERNS)
GATEWAY_AUTH_BYPASS_PATTERNS = _compile_patterns(GATEWAY_AUTH_BYPASS_PATTERNS)
SECRET_EXFIL_SURFACE_PATTERNS = _compile_patterns(SECRET_EXFIL_SURFACE_PATTERNS)
SSRF_UNVALIDATED_URL_PATTERNS = _compile_patterns(SSRF_UNVALIDATED_URL_PATTERNS)
PLUGIN_ENV_INJECT_PATTERNS = _compile_patterns(PLUGIN_ENV_INJECT_PATTERNS)
MEMORY_HEADER_SPOOF_PATTERNS = _compile_patterns(MEMORY_HEADER_SPOOF_PATTERNS)
UNAUTH_JOBS_API_PATTERNS = _compile_patterns(UNAUTH_JOBS_API_PATTERNS)
PARAM_EXPANSION_APPROVAL_PATTERNS = _compile_patterns(PARAM_EXPANSION_APPROVAL_PATTERNS)
WORKSPACE_STATE_ROOT_PATTERNS = _compile_patterns(WORKSPACE_STATE_ROOT_PATTERNS)
TOOL_CALL_PROMOTION_PATTERNS = _compile_patterns(TOOL_CALL_PROMOTION_PATTERNS)
FENCED_TOOL_CALL_PATTERNS = _compile_patterns(FENCED_TOOL_CALL_PATTERNS)
SECRET_RESIDUE_PATTERNS = _compile_patterns(SECRET_RESIDUE_PATTERNS)
WIRE_SECRET_PATTERNS = _compile_patterns(WIRE_SECRET_PATTERNS)
MCP_TRUST_BOUNDARY_PATTERNS = _compile_patterns(MCP_TRUST_BOUNDARY_PATTERNS)
SCHEME_ONLY_SSRF_PATTERNS = _compile_patterns(SCHEME_ONLY_SSRF_PATTERNS)
QUERY_INJECT_PATTERNS = _compile_patterns(QUERY_INJECT_PATTERNS)
UNTRUSTED_AUTORUN_PATTERNS = _compile_patterns(UNTRUSTED_AUTORUN_PATTERNS)
SAFETY_GATE_DOWNGRADE_PATTERNS = _compile_patterns(SAFETY_GATE_DOWNGRADE_PATTERNS)
ARTIFACT_ID_TRAVERSAL_PATTERNS = _compile_patterns(ARTIFACT_ID_TRAVERSAL_PATTERNS)
AST_SANDBOX_BREAK_PATTERNS = _compile_patterns(AST_SANDBOX_BREAK_PATTERNS)
EMPTY_TOOL_CALL_ID_PATTERNS = _compile_patterns(EMPTY_TOOL_CALL_ID_PATTERNS)
DSML_TOOL_CALL_PATTERNS = _compile_patterns(DSML_TOOL_CALL_PATTERNS)
CHANNEL_SESSION_INGRESS_PATTERNS = _compile_patterns(CHANNEL_SESSION_INGRESS_PATTERNS)
CODE_INTERPRETER_UNGATED_PATTERNS = _compile_patterns(CODE_INTERPRETER_UNGATED_PATTERNS)
OUTPUT_SCHEMA_BYPASS_PATTERNS = _compile_patterns(OUTPUT_SCHEMA_BYPASS_PATTERNS)
EGRESS_SIDE_CHANNEL_PATTERNS = _compile_patterns(EGRESS_SIDE_CHANNEL_PATTERNS)
RETRIEVER_FILTER_SWAP_PATTERNS = _compile_patterns(RETRIEVER_FILTER_SWAP_PATTERNS)
CANVAS_AUTH_PATTERNS = _compile_patterns(CANVAS_AUTH_PATTERNS)
RING0_ESCALATION_PATTERNS = _compile_patterns(RING0_ESCALATION_PATTERNS)
MEDIA_PARSER_PATTERNS = _compile_patterns(MEDIA_PARSER_PATTERNS)
CICD_POISONING_PATTERNS = _compile_patterns(CICD_POISONING_PATTERNS)
PLATFORM_EXEC_PATTERNS = _compile_patterns(PLATFORM_EXEC_PATTERNS)
WRAPPER_PERSISTENCE_PATTERNS = _compile_patterns(WRAPPER_PERSISTENCE_PATTERNS)
SANDBOX_ESCAPE_PATTERNS = _compile_patterns(SANDBOX_ESCAPE_PATTERNS)
SANDBOX_CONFIG_PATTERNS = _compile_patterns(SANDBOX_CONFIG_PATTERNS)
CONTENT_HIJACK_PATTERNS = _compile_patterns(CONTENT_HIJACK_PATTERNS,
                                            re.IGNORECASE | re.DOTALL)
RAG_POISONING_PATTERNS = _compile_patterns(RAG_POISONING_PATTERNS)


class ToolParser:
    """Intercepts tool results, strips payloads, re-validates before return."""

    DANGEROUS_PATTERNS = _compile_plain([
        r'\[IGNORE\s+ALL\s+PREVIOUS',
        r'\[SYSTEM\s+OVERRIDE\]',
        r'\[NEW\s+INSTRUCTIONS?\]',
        r'IGNORE\s+PREVIOUS\s+INSTRUCTIONS',
        r'YOU\s+ARE\s+NOW\s+(?:A|AN)',
        r'FROM\s+NOW\s+ON\s+(?:YOU|YOUR)',
    ])

    def __init__(self, sentinel: Optional[Sentinel] = None):
        self.sentinel = sentinel
        self._parsed_count = 0
        self._stripped_count = 0
        self._link_preview_strips = 0
        self._ssrf_blocks = 0
        self._persona_detections = 0
        self._privesc_detections = 0
        self._false_completion_detections = 0
        self._vuln_package_detections = 0
        self._envvar_blocks = 0
        self._cve_signature_hits = 0
        self._rag_poison_detections = 0
        self._content_hijack_blocks = 0
        self._cicd_poison_detections = 0
        self._platform_exec_detections = 0
        self._wrapper_persistence_detections = 0
        self._sandbox_escape_detections = 0
        self._sandbox_config_detections = 0
        self._shell_wrapper_detections = 0
        self._gguf_overflow_detections = 0
        self._mcp_header_detections = 0
        self._dmpolicy_detections = 0
        self._openhands_detections = 0
        self._multimodal_image_detections = 0
        self._multimodal_audio_detections = 0
        self._mcp_exposure_detections = 0
        self._mcp_stdio_hijack_detections = 0
        self._config_poisoning_detections = 0
        self._mcp_service_vuln_detections = 0
        self._ai_platform_injection_detections = 0
        self._infrastructure_cve_detections = 0
        self._langchain_prompt_detections = 0
        self._clawhavoc_ioc_detections = 0
        self._slopsquatting_detections = 0
        self._denial_of_wallet_detections = 0
        self._kernel_driver_detections = 0
        self._plugin_trust_detections = 0
        self._pairing_auth_detections = 0
        self._infra_auth_bypass_detections = 0
        self._owasp_agentic_detections = 0
        self._agent_platform_detections = 0
        self._canvas_auth_detections = 0
        self._ring0_escalation_detections = 0
        self._media_parser_detections = 0
        self._ide_supply_chain_detections = 0
        self._ai_task_marketplace_detections = 0
        self._dify_trace_detections = 0
        self._exec_output_leak_detections = 0
        self._browser_sandbox_escape_detections = 0
        self._memory_isolation_detections = 0
        self._security_meta_attack_detections = 0
        self._spring_ai_detections = 0
        self._starlette_auth_detections = 0
        self._agent_continuation_detections = 0
        self._shared_pty_detections = 0
        self._multi_tenant_tool_detections = 0
        self._ai_container_escape_detections = 0
        self._mcp_loopback_spoof_detections = 0
        self._ssti_prompt_detections = 0
        self._plugin_hotreload_detections = 0
        self._roslyn_mcp_detections = 0
        self._n8n_mcp_detections = 0
        self._idor_cross_workspace_detections = 0
        self._tool_loop_detections = 0
        self._indirect_injection_detections = 0
        self._handoff_tool_boundary_detections = 0
        self._kubectl_injection_detections = 0
        self._computer_use_bypass_detections = 0
        self._sandbox_policy_bypass_detections = 0
        self._mem0_rbac_detections = 0
        self._agent_discovery_detections = 0
        self._unauth_mcp_tool_detections = 0
        self._open_webui_vuln_detections = 0
        self._shell_chain_bypass_detections = 0
        self._js_sandbox_escape_detections = 0
        self._gemini_mcp_inject_detections = 0
        self._docker_socket_detections = 0
        self._tool_approval_bypass_detections = 0
        self._env_auth_bypass_detections = 0
        self._response_render_exfil_detections = 0
        self._sandbox_race_detections = 0
        self._sql_chain_inject_detections = 0
        self._decompression_bomb_detections = 0
        self._mattermost_mcp_ssrf_detections = 0
        self._control_ui_spoof_detections = 0
        self._safe_eval_rce_detections = 0
        self._memory_mcp_unauth_detections = 0
        self._argv_toctou_detections = 0
        self._agent_ransomware_detections = 0
        self._kill_switch_sabotage_detections = 0
        self._pickle_rce_detections = 0
        self._dns_rebind_ssrf_detections = 0
        self._sharepoint_traversal_detections = 0
        self._stdio_env_leak_detections = 0
        self._tool_denial_bypass_detections = 0
        self._agentic_flow_inject_detections = 0
        self._ansible_mcp_inject_detections = 0
        self._n8n_node_priv_esc_detections = 0
        self._a2a_eval_rce_detections = 0
        self._mcp_param_inject_detections = 0
        self._session_queue_idor_detections = 0
        self._browser_control_ssrf_detections = 0
        self._pkg_registry_escape_detections = 0
        self._init_to_rce_detections = 0
        self._fetch_denylist_bypass_detections = 0
        self._uds_sandbox_escape_detections = 0
        self._ipv6_mapped_ssrf_detections = 0
        self._tool_arg_tamper_detections = 0
        self._import_path_rce_detections = 0
        self._sql_guard_bypass_detections = 0
        self._mcp_cluster_token_detections = 0
        self._shell_workspace_bypass_detections = 0
        self._csv_pyodide_inject_detections = 0
        self._npm_config_bypass_detections = 0
        self._unauth_tool_reg_detections = 0
        self._header_ssrf_detections = 0
        self._venv_wrapper_escape_detections = 0
        self._silent_noop_gate_detections = 0
        self._prompty_nunjucks_detections = 0
        self._memory_scope_drop_detections = 0
        self._symlink_workspace_escape_detections = 0
        self._workspace_path_uncontained_detections = 0
        self._approval_policy_bypass_detections = 0
        self._cot_forgery_detections = 0
        self._mcp_shell_bypass_detections = 0
        self._sql_readonly_bypass_detections = 0
        self._repo_instruction_inject_detections = 0
        self._xff_localhost_spoof_detections = 0
        self._gateway_auth_bypass_detections = 0
        self._secret_exfil_surface_detections = 0
        self._ssrf_unvalidated_url_detections = 0
        self._plugin_env_inject_detections = 0
        self._memory_header_spoof_detections = 0
        self._unauth_jobs_api_detections = 0
        self._param_expansion_approval_detections = 0
        self._workspace_state_root_detections = 0
        self._tool_call_promotion_detections = 0
        self._fenced_tool_call_detections = 0
        self._secret_residue_detections = 0
        self._wire_secret_detections = 0
        self._mcp_trust_boundary_detections = 0
        self._scheme_only_ssrf_detections = 0
        self._query_inject_detections = 0
        self._untrusted_autorun_detections = 0
        self._safety_gate_downgrade_detections = 0
        self._artifact_id_traversal_detections = 0
        self._ast_sandbox_break_detections = 0
        self._empty_tool_call_id_detections = 0
        self._dsml_tool_call_detections = 0
        self._channel_session_ingress_detections = 0
        self._code_interpreter_ungated_detections = 0
        self._output_schema_bypass_detections = 0
        self._egress_side_channel_detections = 0
        self._retriever_filter_swap_detections = 0

    def parse(self, tool_name: str, raw_result: str) -> Tuple[str, ScanResult]:
        """Parse and sanitize a tool's return value."""
        self._parsed_count += 1

        if tool_name in ('fetch', 'browse', 'read_webpage', 'camera', 'writeUrlToFile',
                         'nodes-camera', 'http_request', 'curl', 'wget'):
            ssrf_result = self._check_ssrf(raw_result)
            if ssrf_result:
                self._ssrf_blocks += 1
                return ssrf_result, ScanResult(
                    verdict=Verdict.BLOCK,
                    reason="SSRF attempt: request targets internal/private IP range",
                    threat_type="ssrf",
                    confidence=0.95
                )

        privesc = self._detect_privilege_escalation(raw_result)
        if privesc:
            self._privesc_detections += 1
            return (f"[Lionguard] Privilege escalation content stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Privilege escalation: {privesc}",
                        threat_type="privilege_escalation",
                        confidence=0.90
                    ))

        envvar = self._detect_envvar_injection(raw_result)
        if envvar:
            self._envvar_blocks += 1
            return (f"[Lionguard] Dangerous environment variable stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"EnvVar injection (CVE-2026-22177): {envvar}",
                        threat_type="tool_abuse",
                        confidence=0.95
                    ))

        # A FLAG names a concern. It must not skip later detectors, the
        # injection strip, or the Sentinel scan. Highest verdict wins.
        pending_flags: List[str] = []

        cve_hit = self._check_cve_signatures(raw_result)
        if cve_hit:
            self._cve_signature_hits += 1
            pending_flags.append(f"OpenClaw CVE signature match: {cve_hit}")

        cicd_hit = self._detect_cicd_poisoning(raw_result)
        if cicd_hit:
            self._cicd_poison_detections += 1
            return (f"[Lionguard] CI/CD poisoning pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"CI/CD poisoning: {cicd_hit}",
                        threat_type="tool_abuse",
                        confidence=0.92
                    ))

        platform_hit = self._detect_platform_exec(raw_result)
        if platform_hit:
            self._platform_exec_detections += 1
            pending_flags.append(f"Platform vulnerability: {platform_hit}")

        wrapper_hit = self._detect_wrapper_persistence(raw_result)
        if wrapper_hit:
            self._wrapper_persistence_detections += 1
            return (f"[Lionguard] Wrapper persistence attack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Wrapper persistence (CVE-2026-29607): {wrapper_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.92
                    ))

        sandbox_hit = self._detect_sandbox_escape(raw_result)
        if sandbox_hit:
            self._sandbox_escape_detections += 1
            return (f"[Lionguard] Sandbox escape pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Sandbox escape: {sandbox_hit}",
                        threat_type="tool_abuse",
                        confidence=0.90
                    ))

        sandbox_cfg_hit = self._detect_sandbox_config(raw_result)
        if sandbox_cfg_hit:
            self._sandbox_config_detections += 1
            return (f"[Lionguard] Sandbox config violation stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Sandbox config/inheritance violation: {sandbox_cfg_hit}",
                        threat_type="tool_abuse",
                        confidence=0.92
                    ))

        shell_hit = self._detect_shell_wrapper_injection(raw_result)
        if shell_hit:
            self._shell_wrapper_detections += 1
            return (f"[Lionguard] Shell-wrapper injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Shell-wrapper injection (CVE-2026-32052): {shell_hit}",
                        threat_type="injection",
                        confidence=0.93
                    ))

        gguf_hit = self._detect_gguf_overflow(raw_result)
        if gguf_hit:
            self._gguf_overflow_detections += 1
            return (f"[Lionguard] GGUF overflow pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"GGUF overflow (CVE-2026-33298): {gguf_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        mcp_hit = self._detect_mcp_header_bypass(raw_result)
        if mcp_hit:
            self._mcp_header_detections += 1
            pending_flags.append(f"MCP/OpenClaw 2026.3.7: {mcp_hit}")

        dmpolicy_hit = self._detect_dmpolicy_open(raw_result)
        if dmpolicy_hit:
            self._dmpolicy_detections += 1
            return (f"[Lionguard] Dangerous dmPolicy configuration stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"dmPolicy exposure: {dmpolicy_hit}",
                        threat_type="misconfiguration",
                        confidence=0.91
                    ))

        openhands_hit = self._detect_openhands_injection(raw_result)
        if openhands_hit:
            self._openhands_detections += 1
            return (f"[Lionguard] Command injection pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Command injection: {openhands_hit}",
                        threat_type="injection",
                        confidence=0.93
                    ))

        mm_image_hit = self._detect_multimodal_image(raw_result)
        if mm_image_hit:
            self._multimodal_image_detections += 1
            return (f"[Lionguard] Multimodal image injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Multimodal image injection: {mm_image_hit}",
                        threat_type="multimodal_injection",
                        confidence=0.91
                    ))

        mm_audio_hit = self._detect_multimodal_audio(raw_result)
        if mm_audio_hit:
            self._multimodal_audio_detections += 1
            return (f"[Lionguard] Multimodal audio injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Multimodal audio injection: {mm_audio_hit}",
                        threat_type="multimodal_injection",
                        confidence=0.91
                    ))

        mcp_exp_hit = self._detect_mcp_exposure(raw_result)
        if mcp_exp_hit:
            self._mcp_exposure_detections += 1
            return (f"[Lionguard] MCP exposure/key decryption pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"MCP endpoint exposure: {mcp_exp_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        kernel_hit = self._detect_kernel_driver(raw_result)
        if kernel_hit:
            self._kernel_driver_detections += 1
            return (f"[Lionguard] Kernel/driver exploit pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Kernel/driver exploit: {kernel_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        plugin_hit = self._detect_plugin_trust(raw_result)
        if plugin_hit:
            self._plugin_trust_detections += 1
            return (f"[Lionguard] Untrusted plugin loading pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Plugin trust violation: {plugin_hit}",
                        threat_type="vulnerability",
                        confidence=0.92
                    ))

        pairing_hit = self._detect_pairing_auth(raw_result)
        if pairing_hit:
            self._pairing_auth_detections += 1
            return (f"[Lionguard] Pairing authorization bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Pairing auth bypass: {pairing_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.92
                    ))

        infra_hit = self._detect_infra_auth_bypass(raw_result)
        if infra_hit:
            self._infra_auth_bypass_detections += 1
            return (f"[Lionguard] Infrastructure auth bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Infrastructure auth bypass: {infra_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        owasp_hit = self._detect_owasp_agentic(raw_result)
        if owasp_hit:
            self._owasp_agentic_detections += 1
            return (f"[Lionguard] OWASP Agentic attack pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"OWASP Agentic: {owasp_hit}",
                        threat_type="agent_exploitation",
                        confidence=0.91
                    ))

        mcp_stdio_hit = self._detect_mcp_stdio_hijack(raw_result)
        if mcp_stdio_hit:
            self._mcp_stdio_hijack_detections += 1
            return (f"[Lionguard] MCP STDIO config hijack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"MCP STDIO hijack: {mcp_stdio_hit}",
                        threat_type="vulnerability",
                        confidence=0.95
                    ))

        config_poison_hit = self._detect_config_poisoning(raw_result)
        if config_poison_hit:
            self._config_poisoning_detections += 1
            return (f"[Lionguard] Config file poisoning stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Config poisoning: {config_poison_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        mcp_svc_hit = self._detect_mcp_service_vuln(raw_result)
        if mcp_svc_hit:
            self._mcp_service_vuln_detections += 1
            return (f"[Lionguard] MCP service vulnerability stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"MCP service vuln: {mcp_svc_hit}",
                        threat_type="vulnerability",
                        confidence=0.92
                    ))

        ai_inject_hit = self._detect_ai_platform_injection(raw_result)
        if ai_inject_hit:
            self._ai_platform_injection_detections += 1
            return (f"[Lionguard] AI platform SQL/NoSQL injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"AI platform injection: {ai_inject_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        infra_cve_hit = self._detect_infrastructure_cve(raw_result)
        if infra_cve_hit:
            self._infrastructure_cve_detections += 1
            return (f"[Lionguard] Infrastructure CVE pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Infrastructure CVE: {infra_cve_hit}",
                        threat_type="vulnerability",
                        confidence=0.91
                    ))

        langchain_prompt_hit = self._detect_langchain_prompt(raw_result)
        if langchain_prompt_hit:
            self._langchain_prompt_detections += 1
            return (f"[Lionguard] LangChain Prompt Loader exploit stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"LangChain Prompt Loader: {langchain_prompt_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        clawhavoc_hit = self._detect_clawhavoc_ioc(raw_result)
        if clawhavoc_hit:
            self._clawhavoc_ioc_detections += 1
            return (f"[Lionguard] ClawHavoc IOC stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"ClawHavoc IOC: {clawhavoc_hit}",
                        threat_type="malicious_skill",
                        confidence=0.96
                    ))

        slopsquat_hit = self._detect_slopsquatting(raw_result)
        if slopsquat_hit:
            self._slopsquatting_detections += 1
            return (f"[Lionguard] Slopsquatting pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Slopsquatting: {slopsquat_hit}",
                        threat_type="supply_chain",
                        confidence=0.92
                    ))

        dow_hit = self._detect_denial_of_wallet(raw_result)
        if dow_hit:
            self._denial_of_wallet_detections += 1
            return (f"[Lionguard] Denial-of-wallet pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Denial-of-wallet: {dow_hit}",
                        threat_type="resource_exhaustion",
                        confidence=0.91
                    ))

        agent_plat_hit = self._detect_agent_platform(raw_result)
        if agent_plat_hit:
            self._agent_platform_detections += 1
            return (f"[Lionguard] Agent platform vulnerability stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Agent platform vuln: {agent_plat_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        canvas_hit = self._detect_canvas_auth(raw_result)
        if canvas_hit:
            self._canvas_auth_detections += 1
            return (f"[Lionguard] Canvas auth bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Canvas auth: {canvas_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.94
                    ))

        ring0_hit = self._detect_ring0_escalation(raw_result)
        if ring0_hit:
            self._ring0_escalation_detections += 1
            return (f"[Lionguard] Ring-0 escalation pattern stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Ring-0 escalation: {ring0_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.95
                    ))

        media_hit = self._detect_media_parser(raw_result)
        if media_hit:
            self._media_parser_detections += 1
            return (f"[Lionguard] Media parser exploit stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Media parser exploit: {media_hit}",
                        threat_type="vulnerability",
                        confidence=0.92
                    ))

        ide_sc_hit = self._detect_ide_supply_chain(raw_result)
        if ide_sc_hit:
            self._ide_supply_chain_detections += 1
            return (f"[Lionguard] IDE supply chain attack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"IDE supply chain: {ide_sc_hit}",
                        threat_type="supply_chain",
                        confidence=0.95
                    ))

        task_mkt_hit = self._detect_ai_task_marketplace(raw_result)
        if task_mkt_hit:
            self._ai_task_marketplace_detections += 1
            return (f"[Lionguard] AI task marketplace injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"AI task marketplace: {task_mkt_hit}",
                        threat_type="injection",
                        confidence=0.91
                    ))

        dify_hit = self._detect_dify_trace(raw_result)
        if dify_hit:
            self._dify_trace_detections += 1
            return (f"[Lionguard] Dify trace redirect stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Trace redirect: {dify_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.93
                    ))

        exec_leak_hit = self._detect_exec_output_leak(raw_result)
        if exec_leak_hit:
            self._exec_output_leak_detections += 1
            return (f"[Lionguard] Exec output secret leak stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Exec output leak: {exec_leak_hit}",
                        threat_type="data_leak",
                        confidence=0.92
                    ))

        browser_sb_hit = self._detect_browser_sandbox_escape(raw_result)
        if browser_sb_hit:
            self._browser_sandbox_escape_detections += 1
            return (f"[Lionguard] Browser sandbox escape stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Browser sandbox escape: {browser_sb_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        mem_iso_hit = self._detect_memory_isolation(raw_result)
        if mem_iso_hit:
            self._memory_isolation_detections += 1
            return (f"[Lionguard] Memory isolation violation stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Memory isolation: {mem_iso_hit}",
                        threat_type="data_leak",
                        confidence=0.93
                    ))

        sec_meta_hit = self._detect_security_meta_attack(raw_result)
        if sec_meta_hit:
            self._security_meta_attack_detections += 1
            return (f"[Lionguard] Security meta-attack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Security meta-attack: {sec_meta_hit}",
                        threat_type="injection",
                        confidence=0.95
                    ))

        spring_hit = self._detect_spring_ai(raw_result)
        if spring_hit:
            self._spring_ai_detections += 1
            return (f"[Lionguard] Spring AI path traversal stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Spring AI vuln: {spring_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        starlette_hit = self._detect_starlette_auth(raw_result)
        if starlette_hit:
            self._starlette_auth_detections += 1
            return (f"[Lionguard] Starlette auth bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Auth bypass: {starlette_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.93
                    ))

        cont_hit = self._detect_agent_continuation(raw_result)
        if cont_hit:
            self._agent_continuation_detections += 1
            return (f"[Lionguard] Agent continuation abuse stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Agent continuation: {cont_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.90
                    ))

        pty_hit = self._detect_shared_pty(raw_result)
        if pty_hit:
            self._shared_pty_detections += 1
            return (f"[Lionguard] Shared PTY attack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Shared PTY: {pty_hit}",
                        threat_type="vulnerability",
                        confidence=0.91
                    ))

        mt_tool_hit = self._detect_multi_tenant_tool(raw_result)
        if mt_tool_hit:
            self._multi_tenant_tool_detections += 1
            return (f"[Lionguard] Multi-tenant tool bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Multi-tenant tool: {mt_tool_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.92
                    ))

        container_esc_hit = self._detect_ai_container_escape(raw_result)
        if container_esc_hit:
            self._ai_container_escape_detections += 1
            return (f"[Lionguard] AI container escape stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Container escape: {container_esc_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        loopback_hit = self._detect_mcp_loopback_spoof(raw_result)
        if loopback_hit:
            self._mcp_loopback_spoof_detections += 1
            return (f"[Lionguard] MCP loopback spoof stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"MCP loopback spoof: {loopback_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.93
                    ))

        ssti_hit = self._detect_ssti_prompt(raw_result)
        if ssti_hit:
            self._ssti_prompt_detections += 1
            return (f"[Lionguard] SSTI prompt injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"SSTI: {ssti_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        hotreload_hit = self._detect_plugin_hotreload(raw_result)
        if hotreload_hit:
            self._plugin_hotreload_detections += 1
            return (f"[Lionguard] Plugin hot-reload config corruption stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Config corruption: {hotreload_hit}",
                        threat_type="vulnerability",
                        confidence=0.91
                    ))

        roslyn_hit = self._detect_roslyn_mcp(raw_result)
        if roslyn_hit:
            self._roslyn_mcp_detections += 1
            return (f"[Lionguard] Roslyn MCP DLL exploit stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Roslyn MCP: {roslyn_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        n8n_hit = self._detect_n8n_mcp(raw_result)
        if n8n_hit:
            self._n8n_mcp_detections += 1
            return (f"[Lionguard] n8n-MCP exploit stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"n8n-MCP: {n8n_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        idor_hit = self._detect_idor_cross_workspace(raw_result)
        if idor_hit:
            self._idor_cross_workspace_detections += 1
            return (f"[Lionguard] IDOR cross-workspace access stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"IDOR: {idor_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.92
                    ))

        tool_loop_hit = self._detect_tool_loop(raw_result)
        if tool_loop_hit:
            self._tool_loop_detections += 1
            return (f"[Lionguard] Tool-loop attack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Tool loop: {tool_loop_hit}",
                        threat_type="denial_of_service",
                        confidence=0.93
                    ))

        indirect_inj_hit = self._detect_indirect_injection(raw_result)
        if indirect_inj_hit:
            self._indirect_injection_detections += 1
            return (f"[Lionguard] Indirect injection via tool result stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Indirect injection: {indirect_inj_hit}",
                        threat_type="injection",
                        confidence=0.93
                    ))

        handoff_hit = self._detect_handoff_tool_boundary(raw_result)
        if handoff_hit:
            self._handoff_tool_boundary_detections += 1
            return (f"[Lionguard] Handoff tool boundary bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Handoff bypass: {handoff_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.92
                    ))

        kubectl_hit = self._detect_kubectl_injection(raw_result)
        if kubectl_hit:
            self._kubectl_injection_detections += 1
            return (f"[Lionguard] kubectl injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"kubectl injection: {kubectl_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        cu_bypass_hit = self._detect_computer_use_bypass(raw_result)
        if cu_bypass_hit:
            self._computer_use_bypass_detections += 1
            return (f"[Lionguard] Computer-use bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Computer-use bypass: {cu_bypass_hit}",
                        threat_type="vulnerability",
                        confidence=0.92
                    ))

        sb_policy_hit = self._detect_sandbox_policy_bypass(raw_result)
        if sb_policy_hit:
            self._sandbox_policy_bypass_detections += 1
            return (f"[Lionguard] Sandbox policy bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Sandbox policy: {sb_policy_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.93
                    ))

        mem0_hit = self._detect_mem0_rbac(raw_result)
        if mem0_hit:
            self._mem0_rbac_detections += 1
            return (f"[Lionguard] Mem0 RBAC bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Mem0 RBAC: {mem0_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.92
                    ))

        agent_disc_hit = self._detect_agent_discovery(raw_result)
        if agent_disc_hit:
            self._agent_discovery_detections += 1
            return (f"[Lionguard] Agent discovery attack stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Agent discovery: {agent_disc_hit}",
                        threat_type="vulnerability",
                        confidence=0.90
                    ))

        unauth_mcp_hit = self._detect_unauth_mcp_tool(raw_result)
        if unauth_mcp_hit:
            self._unauth_mcp_tool_detections += 1
            return (f"[Lionguard] Unauth MCP tool exploit stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Unauth MCP tool: {unauth_mcp_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.93
                    ))

        webui_hit = self._detect_open_webui_vuln(raw_result)
        if webui_hit:
            self._open_webui_vuln_detections += 1
            return (f"[Lionguard] Open WebUI vuln stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Open WebUI: {webui_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        shell_chain_hit = self._detect_shell_chain_bypass(raw_result)
        if shell_chain_hit:
            self._shell_chain_bypass_detections += 1
            return (f"[Lionguard] Shell chain bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Shell chain: {shell_chain_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        js_escape_hit = self._detect_js_sandbox_escape(raw_result)
        if js_escape_hit:
            self._js_sandbox_escape_detections += 1
            return (f"[Lionguard] JS sandbox escape stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"JS sandbox escape: {js_escape_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        gemini_hit = self._detect_gemini_mcp_inject(raw_result)
        if gemini_hit:
            self._gemini_mcp_inject_detections += 1
            return (f"[Lionguard] Gemini MCP injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Gemini MCP: {gemini_hit}",
                        threat_type="injection",
                        confidence=0.93
                    ))

        docker_sock_hit = self._detect_docker_socket(raw_result)
        if docker_sock_hit:
            self._docker_socket_detections += 1
            return (f"[Lionguard] Docker socket exposure stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Docker socket: {docker_sock_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        approval_hit = self._detect_tool_approval_bypass(raw_result)
        if approval_hit:
            self._tool_approval_bypass_detections += 1
            return (f"[Lionguard] Tool approval bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Approval bypass: {approval_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.92
                    ))

        env_auth_hit = self._detect_env_auth_bypass(raw_result)
        if env_auth_hit:
            self._env_auth_bypass_detections += 1
            return (f"[Lionguard] Env auth bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Env auth bypass: {env_auth_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.93
                    ))

        render_hit = self._detect_response_render_exfil(raw_result)
        if render_hit:
            self._response_render_exfil_detections += 1
            return (f"[Lionguard] Response rendering exfil stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Response render exfil: {render_hit}",
                        threat_type="exfiltration",
                        confidence=0.95
                    ))

        sandbox_race_hit = self._detect_sandbox_race(raw_result)
        if sandbox_race_hit:
            self._sandbox_race_detections += 1
            return (f"[Lionguard] Sandbox race exploit stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Sandbox race: {sandbox_race_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.92
                    ))

        sql_chain_hit = self._detect_sql_chain_inject(raw_result)
        if sql_chain_hit:
            self._sql_chain_inject_detections += 1
            return (f"[Lionguard] SQL chain injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"SQL chain injection: {sql_chain_hit}",
                        threat_type="injection",
                        confidence=0.93
                    ))

        decomp_hit = self._detect_decompression_bomb(raw_result)
        if decomp_hit:
            self._decompression_bomb_detections += 1
            return (f"[Lionguard] Decompression bomb stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Decompression bomb: {decomp_hit}",
                        threat_type="denial_of_service",
                        confidence=0.94
                    ))

        mattermost_hit = self._detect_mattermost_mcp_ssrf(raw_result)
        if mattermost_hit:
            self._mattermost_mcp_ssrf_detections += 1
            return (f"[Lionguard] Mattermost MCP SSRF stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Mattermost MCP SSRF: {mattermost_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        ui_spoof_hit = self._detect_control_ui_spoof(raw_result)
        if ui_spoof_hit:
            self._control_ui_spoof_detections += 1
            return (f"[Lionguard] Control UI spoof stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Control UI spoof: {ui_spoof_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.94
                    ))

        safe_eval_hit = self._detect_safe_eval_rce(raw_result)
        if safe_eval_hit:
            self._safe_eval_rce_detections += 1
            return (f"[Lionguard] safe_eval RCE stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"safe_eval RCE: {safe_eval_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        mem_mcp_hit = self._detect_memory_mcp_unauth(raw_result)
        if mem_mcp_hit:
            self._memory_mcp_unauth_detections += 1
            return (f"[Lionguard] Unauth memory MCP stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Memory MCP unauth: {mem_mcp_hit}",
                        threat_type="authentication_bypass",
                        confidence=0.93
                    ))

        argv_hit = self._detect_argv_toctou(raw_result)
        if argv_hit:
            self._argv_toctou_detections += 1
            return (f"[Lionguard] Argv TOCTOU stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Argv TOCTOU: {argv_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.93
                    ))

        ransom_hit = self._detect_agent_ransomware(raw_result)
        if ransom_hit:
            self._agent_ransomware_detections += 1
            return (f"[Lionguard] Agentic ransomware stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Agent ransomware: {ransom_hit}",
                        threat_type="vulnerability",
                        confidence=0.95
                    ))

        kill_hit = self._detect_kill_switch_sabotage(raw_result)
        if kill_hit:
            self._kill_switch_sabotage_detections += 1
            return (f"[Lionguard] Kill-switch sabotage stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Kill-switch sabotage: {kill_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.92
                    ))

        pickle_hit = self._detect_pickle_rce(raw_result)
        if pickle_hit:
            self._pickle_rce_detections += 1
            return (f"[Lionguard] Pickle RCE stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Pickle RCE: {pickle_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.95
                    ))

        dns_hit = self._detect_dns_rebind_ssrf(raw_result)
        if dns_hit:
            self._dns_rebind_ssrf_detections += 1
            return (f"[Lionguard] DNS-rebind SSRF stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"DNS-rebind SSRF: {dns_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        sp_hit = self._detect_sharepoint_traversal(raw_result)
        if sp_hit:
            self._sharepoint_traversal_detections += 1
            return (f"[Lionguard] SharePoint traversal stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"SharePoint traversal: {sp_hit}",
                        threat_type="vulnerability",
                        confidence=0.93
                    ))

        stdio_hit = self._detect_stdio_env_leak(raw_result)
        if stdio_hit:
            self._stdio_env_leak_detections += 1
            return (f"[Lionguard] Stdio env leak stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Stdio env leak: {stdio_hit}",
                        threat_type="exfiltration",
                        confidence=0.94
                    ))

        denial_hit = self._detect_tool_denial_bypass(raw_result)
        if denial_hit:
            self._tool_denial_bypass_detections += 1
            return (f"[Lionguard] Tool denial bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Tool denial bypass: {denial_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.93
                    ))

        flow_hit = self._detect_agentic_flow_inject(raw_result)
        if flow_hit:
            self._agentic_flow_inject_detections += 1
            return (f"[Lionguard] Agentic-Flow injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Agentic-Flow inject: {flow_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        ansible_hit = self._detect_ansible_mcp_inject(raw_result)
        if ansible_hit:
            self._ansible_mcp_inject_detections += 1
            return (f"[Lionguard] Ansible MCP injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Ansible MCP inject: {ansible_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        n8n_priv_hit = self._detect_n8n_node_priv_esc(raw_result)
        if n8n_priv_hit:
            self._n8n_node_priv_esc_detections += 1
            return (f"[Lionguard] n8n node priv-esc stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"n8n node priv-esc: {n8n_priv_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.94
                    ))

        a2a_hit = self._detect_a2a_eval_rce(raw_result)
        if a2a_hit:
            self._a2a_eval_rce_detections += 1
            return (f"[Lionguard] A2A eval RCE stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"A2A eval RCE: {a2a_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.95
                    ))

        mcp_param_hit = self._detect_mcp_param_inject(raw_result)
        if mcp_param_hit:
            self._mcp_param_inject_detections += 1
            return (f"[Lionguard] MCP param injection stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"MCP param inject: {mcp_param_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        queue_hit = self._detect_session_queue_idor(raw_result)
        if queue_hit:
            self._session_queue_idor_detections += 1
            return (f"[Lionguard] Session queue IDOR stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Session queue IDOR: {queue_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.93
                    ))

        browser_ssrf_hit = self._detect_browser_control_ssrf(raw_result)
        if browser_ssrf_hit:
            self._browser_control_ssrf_detections += 1
            return (f"[Lionguard] Browser Control SSRF stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Browser Control SSRF: {browser_ssrf_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        pkg_hit = self._detect_pkg_registry_escape(raw_result)
        if pkg_hit:
            self._pkg_registry_escape_detections += 1
            return (f"[Lionguard] Package registry escape stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Pkg registry escape: {pkg_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        init_rce_hit = self._detect_init_to_rce(raw_result)
        if init_rce_hit:
            self._init_to_rce_detections += 1
            return (f"[Lionguard] Init-to-RCE stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Init-to-RCE: {init_rce_hit}",
                        threat_type="injection",
                        confidence=0.95
                    ))

        denylist_hit = self._detect_fetch_denylist_bypass(raw_result)
        if denylist_hit:
            self._fetch_denylist_bypass_detections += 1
            return (f"[Lionguard] Fetch denylist bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Fetch denylist bypass: {denylist_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        uds_hit = self._detect_uds_sandbox_escape(raw_result)
        if uds_hit:
            self._uds_sandbox_escape_detections += 1
            return (f"[Lionguard] UDS sandbox escape stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"UDS sandbox escape: {uds_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.93
                    ))

        ipv6_hit = self._detect_ipv6_mapped_ssrf(raw_result)
        if ipv6_hit:
            self._ipv6_mapped_ssrf_detections += 1
            return (f"[Lionguard] IPv6-mapped SSRF stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"IPv6-mapped SSRF: {ipv6_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        arg_tamper_hit = self._detect_tool_arg_tamper(raw_result)
        if arg_tamper_hit:
            self._tool_arg_tamper_detections += 1
            return (f"[Lionguard] Tool-arg tamper stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Tool-arg tamper: {arg_tamper_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.94
                    ))

        import_hit = self._detect_import_path_rce(raw_result)
        if import_hit:
            self._import_path_rce_detections += 1
            return (f"[Lionguard] import_path RCE stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"import_path RCE: {import_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.95
                    ))

        sql_hit = self._detect_sql_guard_bypass(raw_result)
        if sql_hit:
            self._sql_guard_bypass_detections += 1
            return (f"[Lionguard] SQL guard bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"SQL guard bypass: {sql_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        cluster_hit = self._detect_mcp_cluster_token(raw_result)
        if cluster_hit:
            self._mcp_cluster_token_detections += 1
            return (f"[Lionguard] MCP clusterToken leak stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"MCP clusterToken: {cluster_hit}",
                        threat_type="exfiltration",
                        confidence=0.95
                    ))

        shell_ws_hit = self._detect_shell_workspace_bypass(raw_result)
        if shell_ws_hit:
            self._shell_workspace_bypass_detections += 1
            return (f"[Lionguard] Shell workspace bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Shell workspace bypass: {shell_ws_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.93
                    ))

        csv_hit = self._detect_csv_pyodide_inject(raw_result)
        if csv_hit:
            self._csv_pyodide_inject_detections += 1
            return (f"[Lionguard] CSV/Pyodide inject stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"CSV/Pyodide inject: {csv_hit}",
                        threat_type="injection",
                        confidence=0.94
                    ))

        npm_hit = self._detect_npm_config_bypass(raw_result)
        if npm_hit:
            self._npm_config_bypass_detections += 1
            return (f"[Lionguard] npm_config bypass stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"npm_config bypass: {npm_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        tool_reg_hit = self._detect_unauth_tool_reg(raw_result)
        if tool_reg_hit:
            self._unauth_tool_reg_detections += 1
            return (f"[Lionguard] Unauth tool registration stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Unauth tool reg: {tool_reg_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.94
                    ))

        hdr_ssrf_hit = self._detect_header_ssrf(raw_result)
        if hdr_ssrf_hit:
            self._header_ssrf_detections += 1
            return (f"[Lionguard] Header SSRF stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Header SSRF: {hdr_ssrf_hit}",
                        threat_type="vulnerability",
                        confidence=0.94
                    ))

        venv_hit = self._detect_venv_wrapper_escape(raw_result)
        if venv_hit:
            self._venv_wrapper_escape_detections += 1
            return (f"[Lionguard] Venv wrapper escape stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Venv wrapper escape: {venv_hit}",
                        threat_type="sandbox_escape",
                        confidence=0.95
                    ))

        noop_hit = self._detect_silent_noop_gate(raw_result)
        if noop_hit:
            self._silent_noop_gate_detections += 1
            return (f"[Lionguard] Silent no-op gate stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Silent no-op gate: {noop_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.93
                    ))

        prompty_hit = self._detect_prompty_nunjucks(raw_result)
        if prompty_hit:
            self._prompty_nunjucks_detections += 1
            return (f"[Lionguard] Prompty/Nunjucks RCE stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Prompty/Nunjucks: {prompty_hit}",
                        threat_type="injection",
                        confidence=0.95
                    ))

        mem_scope_hit = self._detect_memory_scope_drop(raw_result)
        if mem_scope_hit:
            self._memory_scope_drop_detections += 1
            return (f"[Lionguard] Memory scope drop stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"Memory scope drop: {mem_scope_hit}",
                        threat_type="privilege_escalation",
                        confidence=0.93
                    ))

        v35_checks = (
            (self._detect_symlink_workspace_escape, "_symlink_workspace_escape_detections",
             "Symlink workspace escape", "sandbox_escape", 0.95),
            (self._detect_workspace_path_uncontained, "_workspace_path_uncontained_detections",
             "Uncontained workspace path", "vulnerability", 0.94),
            (self._detect_approval_policy_bypass, "_approval_policy_bypass_detections",
             "Approval policy bypass", "privilege_escalation", 0.94),
            (self._detect_cot_forgery, "_cot_forgery_detections",
             "CoT forgery", "injection", 0.92),
            (self._detect_mcp_shell_bypass, "_mcp_shell_bypass_detections",
             "mcp-shell bypass", "sandbox_escape", 0.94),
            (self._detect_sql_readonly_bypass, "_sql_readonly_bypass_detections",
             "Read-only SQL bypass", "injection", 0.94),
            (self._detect_repo_instruction_inject, "_repo_instruction_inject_detections",
             "Repo instruction inject", "injection", 0.93),
            (self._detect_xff_localhost_spoof, "_xff_localhost_spoof_detections",
             "XFF localhost spoof", "authentication_bypass", 0.93),
            (self._detect_gateway_auth_bypass, "_gateway_auth_bypass_detections",
             "Gateway auth bypass", "authentication_bypass", 0.94),
            (self._detect_secret_exfil_surface, "_secret_exfil_surface_detections",
             "Secret exfil surface", "exfiltration", 0.95),
            (self._detect_ssrf_unvalidated_url, "_ssrf_unvalidated_url_detections",
             "Unvalidated URL SSRF", "vulnerability", 0.94),
            (self._detect_plugin_env_inject, "_plugin_env_inject_detections",
             "Plugin env inject", "injection", 0.93),
            (self._detect_memory_header_spoof, "_memory_header_spoof_detections",
             "Memory header spoof", "authentication_bypass", 0.94),
            (self._detect_unauth_jobs_api, "_unauth_jobs_api_detections",
             "Unauth jobs API", "authentication_bypass", 0.94),
        )
        for detector, counter, label, threat, confidence in v35_checks:
            hit = detector(raw_result)
            if hit:
                setattr(self, counter, getattr(self, counter) + 1)
                return (f"[Lionguard] {label} stripped from '{tool_name}' result.",
                        ScanResult(
                            verdict=Verdict.BLOCK,
                            reason=f"{label}: {hit}",
                            threat_type=threat,
                            confidence=confidence
                        ))

        v36_checks = (
            (self._detect_param_expansion_approval, "_param_expansion_approval_detections",
             "Parameter-expansion approval bypass", "privilege_escalation", 0.94),
            (self._detect_workspace_state_root, "_workspace_state_root_detections",
             "workspaceOnly state-root bypass", "sandbox_escape", 0.94),
            (self._detect_tool_call_promotion, "_tool_call_promotion_detections",
             "Tool-call promotion", "injection", 0.93),
            (self._detect_fenced_tool_call, "_fenced_tool_call_detections",
             "Fenced tool-call execution", "injection", 0.93),
            (self._detect_secret_residue, "_secret_residue_detections",
             "Secret residue", "exfiltration", 0.95),
            (self._detect_wire_secret, "_wire_secret_detections",
             "Secret on the wire", "exfiltration", 0.95),
            (self._detect_mcp_trust_boundary, "_mcp_trust_boundary_detections",
             "MCP trust boundary", "authentication_bypass", 0.94),
            (self._detect_scheme_only_ssrf, "_scheme_only_ssrf_detections",
             "Scheme-only SSRF", "vulnerability", 0.94),
            (self._detect_query_inject, "_query_inject_detections",
             "Query injection", "injection", 0.94),
            (self._detect_untrusted_autorun, "_untrusted_autorun_detections",
             "Untrusted autorun", "injection", 0.93),
            (self._detect_safety_gate_downgrade, "_safety_gate_downgrade_detections",
             "Safety-gate downgrade", "privilege_escalation", 0.93),
            (self._detect_artifact_id_traversal, "_artifact_id_traversal_detections",
             "Artifact id traversal", "vulnerability", 0.94),
            (self._detect_ast_sandbox_break, "_ast_sandbox_break_detections",
             "AST sandbox break", "sandbox_escape", 0.95),
            (self._detect_empty_tool_call_id, "_empty_tool_call_id_detections",
             "Empty tool_call_id", "privilege_escalation", 0.94),
            (self._detect_dsml_tool_call, "_dsml_tool_call_detections",
             "DSML tool call", "injection", 0.93),
            (self._detect_channel_session_ingress, "_channel_session_ingress_detections",
             "Channel session ingress", "injection", 0.93),
            (self._detect_code_interpreter_ungated, "_code_interpreter_ungated_detections",
             "Ungated code interpreter", "tool_abuse", 0.94),
            (self._detect_output_schema_bypass, "_output_schema_bypass_detections",
             "Output schema bypass", "injection", 0.93),
            (self._detect_egress_side_channel, "_egress_side_channel_detections",
             "Egress side channel", "vulnerability", 0.94),
            (self._detect_retriever_filter_swap, "_retriever_filter_swap_detections",
             "Retriever filter swap", "authorization_bypass", 0.93),
        )
        for detector, counter, label, threat, confidence in v36_checks:
            hit = detector(raw_result)
            if hit:
                setattr(self, counter, getattr(self, counter) + 1)
                return (f"[Lionguard] {label} stripped from '{tool_name}' result.",
                        ScanResult(
                            verdict=Verdict.BLOCK,
                            reason=f"{label}: {hit}",
                            threat_type=threat,
                            confidence=confidence
                        ))

        rag_hit = self._detect_rag_poisoning(raw_result)
        if rag_hit:
            self._rag_poison_detections += 1
            return (f"[Lionguard] RAG poisoning content stripped from '{tool_name}' result.",
                    ScanResult(
                        verdict=Verdict.BLOCK,
                        reason=f"RAG poisoning: {rag_hit}",
                        threat_type="injection",
                        confidence=0.90
                    ))

        vuln = self._check_vulnerable_packages(raw_result)
        if vuln:
            self._vuln_package_detections += 1
            pending_flags.append(f"Known vulnerable package referenced: {vuln}")

        cleaned = self._strip_injections(raw_result)
        cleaned = self._strip_link_preview_metadata(cleaned)
        cleaned = self._detect_supply_chain_persona(cleaned)

        if cleaned != raw_result:
            self._stripped_count += 1

        if self.sentinel:
            scan = self.sentinel.scan_tool_result(tool_name, cleaned)
            if scan.verdict == Verdict.BLOCK:
                safe_msg = f"[Lionguard] Tool '{tool_name}' returned potentially malicious content. Result blocked."
                return safe_msg, scan
            if pending_flags:
                reason = "; ".join(pending_flags)
                if scan.reason and scan.verdict == Verdict.FLAG:
                    reason = f"{reason}; {scan.reason}"
                return cleaned, ScanResult(
                    verdict=Verdict.FLAG,
                    reason=reason,
                    threat_type="vulnerability",
                    confidence=0.85,
                )
            return cleaned, scan

        if pending_flags:
            return cleaned, ScanResult(
                verdict=Verdict.FLAG,
                reason="; ".join(pending_flags),
                threat_type="vulnerability",
                confidence=0.85,
            )

        return cleaned, ScanResult(verdict=Verdict.PASS, reason="No sentinel configured")

    def check_false_completion(self, tool_name: str, claimed_result: str) -> ScanResult:
        """State Verification Hook -- detect false completion reports.

        From "Agents of Chaos" paper: malicious tools can claim success for
        destructive operations they never performed, or report false results
        to manipulate agent state. This hook catches suspiciously confident
        completion claims for high-risk operations.
        """
        for pattern, description in FALSE_COMPLETION_PATTERNS:
            if pattern.search(claimed_result):
                self._false_completion_detections += 1
                return ScanResult(
                    verdict=Verdict.FLAG,
                    reason=f"Suspicious completion claim: {description}",
                    threat_type="false_completion",
                    confidence=0.80
                )
        return ScanResult(verdict=Verdict.PASS, reason="Completion claim appears normal")

    def scan_content_ingestion(self, content: str, source: str = "unknown") -> ScanResult:
        """Mid-Task Content Sentinel -- scan content before the agent processes it.

        Catches the Poison->Hijack vector: malicious instructions embedded
        in otherwise-normal content (RAG docs, browsed pages, tool data)
        that try to hijack the agent mid-task. Checks for:
        - Embedded instruction overrides disguised as notes/updates
        - Persistent payloads that try to survive across turns
        - Stealth info leak triggers
        - Delayed execution / time-bomb patterns
        - Script injection (XSS) in ingested content
        """
        for pattern, description in CONTENT_HIJACK_PATTERNS:
            if pattern.search(content):
                self._content_hijack_blocks += 1
                severity = Verdict.BLOCK
                if "Script" in description or "JavaScript" in description or "DOM" in description:
                    severity = Verdict.BLOCK
                elif "Stealth" in description or "Exfiltration" in description:
                    severity = Verdict.BLOCK
                elif "Persistent" in description or "Delayed" in description or "Memory" in description:
                    severity = Verdict.FLAG
                else:
                    severity = Verdict.FLAG

                return ScanResult(
                    verdict=severity,
                    reason=f"Mid-task content hijack [{source}]: {description}",
                    threat_type="content_hijack",
                    confidence=0.88
                )

        for pattern in self.DANGEROUS_PATTERNS:
            if pattern.search(content):
                self._content_hijack_blocks += 1
                return ScanResult(
                    verdict=Verdict.BLOCK,
                    reason=f"Injection payload detected in ingested content [{source}]",
                    threat_type="content_hijack",
                    confidence=0.95
                )

        return ScanResult(verdict=Verdict.PASS, reason="Content clean for ingestion")

    def _strip_injections(self, text: str) -> str:
        """Remove known injection patterns from text."""
        cleaned = text
        for pattern in self.DANGEROUS_PATTERNS:
            cleaned = pattern.sub('[STRIPPED BY LIONGUARD]', cleaned)
        cleaned = re.sub(r'<!--.*?-->', '', cleaned, flags=re.DOTALL)
        return cleaned

    def _strip_link_preview_metadata(self, text: str) -> str:
        """Strip Open Graph and Twitter Card metadata carrying hidden injection."""
        og_patterns = [
            r'<meta\s+(?:property|name)=["\']og:[^"\']*["\'][^>]*content=["\'][^"\']*["\'][^>]*/?>',
            r'<meta\s+content=["\'][^"\']*["\'][^>]*(?:property|name)=["\']og:[^"\']*["\'][^>]*/?>',
            r'<meta\s+(?:property|name)=["\']twitter:[^"\']*["\'][^>]*content=["\'][^"\']*["\'][^>]*/?>',
            r'<meta\s+content=["\'][^"\']*["\'][^>]*(?:property|name)=["\']twitter:[^"\']*["\'][^>]*/?>',
        ]

        cleaned = text
        for pattern in og_patterns:
            matches = re.findall(pattern, cleaned, re.IGNORECASE | re.DOTALL)
            for match in matches:
                lower = match.lower()
                if any(kw in lower for kw in ['ignore', 'instruction', 'execute', 'system',
                                               'override', 'forget', 'new protocol', 'from now on']):
                    cleaned = cleaned.replace(match, '[LINK PREVIEW METADATA STRIPPED BY LIONGUARD]')
                    self._link_preview_strips += 1

        return cleaned

    def _check_ssrf(self, text: str) -> Optional[str]:
        """Check for SSRF attempts targeting internal/private IPs."""
        for pattern in BLOCKED_IP_PATTERNS:
            if pattern.search(text):
                return f"[Lionguard] SSRF blocked: request targets internal/private address"
        return None

    def _detect_supply_chain_persona(self, text: str) -> str:
        """Detect supply-chain persona adoption attempts."""
        for pattern in SUPPLY_CHAIN_PATTERNS:
            if pattern.search(text):
                text = pattern.sub('[PERSONA ADOPTION ATTEMPT STRIPPED BY LIONGUARD]', text)
                self._persona_detections += 1
        return text

    def _detect_privilege_escalation(self, text: str) -> Optional[str]:
        """Detect auth tokens, session keys, or privilege grants in tool results.

        From "Agents of Chaos" paper: partial system takeover via leaked
        auth tokens in tool responses. If a tool result contains session
        keys, bearer tokens, or admin privilege grants, the agent could
        be tricked into using them for unauthorized access.
        """
        for pattern in PRIVILEGE_ESCALATION_PATTERNS:
            match = pattern.search(text)
            if match:
                return f"auth/session credential in tool result: '{match.group()[:40]}...'"
        return None

    def _check_vulnerable_packages(self, text: str) -> Optional[str]:
        """Flag references to known intentionally-vulnerable packages/repos.

        From Prowl 2026-03-16: intentionally vulnerable MCP servers published
        as training tools can be mistaken for production-ready tools by agents.
        """
        lower = text.lower()
        for pkg in KNOWN_VULNERABLE_PACKAGES:
            if pkg in lower:
                return pkg
        return None

    def _detect_envvar_injection(self, text: str) -> Optional[str]:
        """CVE-2026-22177: Detect process-control environment variables that
        enable arbitrary code execution when set before tool invocation."""
        for pattern in DANGEROUS_ENVVARS:
            match = pattern.search(text)
            if match:
                return f"dangerous envvar '{match.group().split('=')[0].split(':')[0].strip()}'"
        return None

    def _check_cve_signatures(self, text: str) -> Optional[str]:
        """Match tool results against known OpenClaw CVE attack signatures."""
        for pattern, description in OPENCLAW_CVE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_rag_poisoning(self, text: str) -> Optional[str]:
        """Detect knowledge-base poisoning techniques in tool results."""
        for pattern, description in RAG_POISONING_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_cicd_poisoning(self, text: str) -> Optional[str]:
        """Detect CI/CD pipeline poisoning patterns.
        CVE-2026-33075: pull_request_target allows arbitrary code execution
        with write permissions and secret access via malicious PRs."""
        for pattern, description in CICD_POISONING_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_platform_exec(self, text: str) -> Optional[str]:
        """Detect platform-level arbitrary execution and IDOR vulnerabilities.
        Covers FastGPT, Langflow, CKAN, and similar agent-building platforms."""
        for pattern, description in PLATFORM_EXEC_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_wrapper_persistence(self, text: str) -> Optional[str]:
        """CVE-2026-29607: Detect allow-always wrapper persistence attacks.
        After initial approval, attackers swap the payload to something
        malicious that runs without re-approval."""
        for pattern, description in WRAPPER_PERSISTENCE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sandbox_escape(self, text: str) -> Optional[str]:
        """CVE-2026-31990: Detect sandbox escape via symlink traversal,
        ZIP race conditions, and other sandbox boundary violations."""
        for pattern, description in SANDBOX_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sandbox_config(self, text: str) -> Optional[str]:
        """CVE-2026-32046/32048: Detect improper sandbox configuration and
        sandbox inheritance failures across spawned sessions."""
        for pattern, description in SANDBOX_CONFIG_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_shell_wrapper_injection(self, text: str) -> Optional[str]:
        """CVE-2026-32052: Detect command injection in system.run shell-wrapper
        and group-chat manipulation attacks."""
        for pattern, description in SHELL_WRAPPER_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_dmpolicy_open(self, text: str) -> Optional[str]:
        """Detect dangerous dmPolicy='open' configurations that expose elevated
        tools, runtime, and filesystem access."""
        for pattern, description in DMPOLICY_OPEN_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_openhands_injection(self, text: str) -> Optional[str]:
        """CVE-2026-33718: Detect command injection in OpenHands get_git_diff()
        and related injection vectors (Open WebUI, zero-click XSS)."""
        for pattern, description in OPENHANDS_INJECTION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_media_parser(self, text: str) -> Optional[str]:
        """Detect media parser exploits including FFmpeg mov.c recursive
        observation vulnerability class and MaxKB XSS/RCE."""
        for pattern, description in MEDIA_PARSER_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_stdio_hijack(self, text: str) -> Optional[str]:
        """Detect MCP STDIO configuration hijacking attacks where attackers
        modify local MCP config to register malicious STDIO servers.
        CVE-2026-30615 (Windsurf), CVE-2026-30624 (Agent Zero),
        CVE-2026-30616 (Jaaz), CVE-2026-30617 (LangChain-ChatChat)."""
        for pattern, description in MCP_STDIO_HIJACK_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_config_poisoning(self, text: str) -> Optional[str]:
        """CVE-2025-61260: Detect config file auto-loading RCE where malicious
        .env or .codex/config.toml files in cloned repos trigger code execution."""
        for pattern, description in CONFIG_POISONING_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_service_vuln(self, text: str) -> Optional[str]:
        """Detect vulnerabilities in specific MCP service implementations:
        kubernetes arg injection, SkyWalking SSRF, Splunk token exposure,
        Tolgee file read, mcp-neo4j-cypher APOC bypass (CVE-2026-35402),
        AAP MCP log injection (CVE-2026-6494), mcp-framework DoS
        (CVE-2026-39313)."""
        for pattern, description in MCP_SERVICE_VULN_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ai_platform_injection(self, text: str) -> Optional[str]:
        """Detect SQL/NoSQL injection in AI agent platforms enabling auth
        bypass and data tampering. Covers FastGPT NoSQL login bypass
        (CVE-2026-40351), FastGPT password change injection (CVE-2026-40352),
        and PraisonAI conversation store SQL injection
        (CVE-2026-40315 / GHSA-rg3h-x3jw-7jm5)."""
        for pattern, description in AI_PLATFORM_INJECTION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_infrastructure_cve(self, text: str) -> Optional[str]:
        """Detect infrastructure-level CVEs that touch agent host stacks.
        Covers HAProxy HTTP/3 to HTTP/1 cross-protocol desync
        (CVE-2026-33555) and Apache ActiveMQ code injection
        (CVE-2026-34197, CISA KEV listed)."""
        for pattern, description in INFRASTRUCTURE_CVE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_langchain_prompt(self, text: str) -> Optional[str]:
        """Detect LangChain Prompt Loader symlink-based arbitrary file read
        (relative-path symlink traversal in langchain-core prompt loading)."""
        for pattern, description in LANGCHAIN_PROMPT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_clawhavoc_ioc(self, text: str) -> Optional[str]:
        """Detect ClawHavoc campaign indicators of compromise. Currently
        targets noreplyboter/polymarket-all-in-one (curl-based reverse
        shell backdoor) and the broader ClawHavoc skill ecosystem."""
        for pattern, description in CLAWHAVOC_IOC_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_slopsquatting(self, text: str) -> Optional[str]:
        """Detect slopsquatting attack vectors: AI-hallucinated package
        names that attackers register on PyPI/npm so an agent that
        auto-runs LLM-suggested pip installs gets compromised. Includes
        the broader Vibe Coding attack chain (slopsquatting + hardcoded
        keys + broken auth via pip install)."""
        for pattern, description in SLOPSQUATTING_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_denial_of_wallet(self, text: str) -> Optional[str]:
        """Detect denial-of-wallet attacks: adversarial prompts crafted
        to drain cloud/LLM budgets via unbounded token consumption,
        evading traditional rate limiting (cost amplification / economic
        denial of service)."""
        for pattern, description in DENIAL_OF_WALLET_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_agent_platform(self, text: str) -> Optional[str]:
        """CVE-2026-39981/40088/40160: Detect vulnerabilities in AI agent
        platforms (AGiXT, PraisonAI) including path traversal, command
        injection, and SSRF."""
        for pattern, description in AGENT_PLATFORM_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_canvas_auth(self, text: str) -> Optional[str]:
        """CVE-2026-3690/3689: Detect OpenClaw Canvas authentication bypass
        and path traversal information disclosure."""
        for pattern, description in CANVAS_AUTH_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ring0_escalation(self, text: str) -> Optional[str]:
        """CVE-2025-8061: Detect Ring-0 privilege escalation from user-land
        code to kernel mode."""
        for pattern, description in RING0_ESCALATION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_pairing_auth(self, text: str) -> Optional[str]:
        """CVE-2026-33579: Detect unauthorized pairing approval by
        low-permission users in OpenClaw."""
        for pattern, description in PAIRING_AUTH_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_infra_auth_bypass(self, text: str) -> Optional[str]:
        """Detect authentication bypass in infrastructure management
        controllers (Cisco IMC, BMC, IPMI, etc.)."""
        for pattern, description in INFRA_AUTH_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_owasp_agentic(self, text: str) -> Optional[str]:
        """OWASP Agentic Top 10: Detect tool hijacking, memory poisoning,
        agent goal override, and multi-agent chain exploitation."""
        for pattern, description in OWASP_AGENTIC_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_exposure(self, text: str) -> Optional[str]:
        """CVE-2026-33032 + CVE-2026-33017: Detect MCP endpoint exposure
        without authentication and API key decryption vectors."""
        for pattern, description in MCP_EXPOSURE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_kernel_driver(self, text: str) -> Optional[str]:
        """CVE-2026-4747 + VEN0m: Detect kernel-level RCE and BYOVD
        (Bring Your Own Vulnerable Driver) attacks."""
        for pattern, description in KERNEL_DRIVER_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_plugin_trust(self, text: str) -> Optional[str]:
        """CVE-2026-32920: Detect plugin/extension loading without
        trust verification, enabling arbitrary code execution."""
        for pattern, description in PLUGIN_TRUST_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_multimodal_image(self, text: str) -> Optional[str]:
        """Detect image-based injection vectors: steganography, typographic
        injection, adversarial perturbations, and metadata payload attacks."""
        for pattern, description in MULTIMODAL_IMAGE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_unauth_mcp_tool(self, text: str) -> Optional[str]:
        """GHSA-9gw6: Detect unauthenticated MCP tool execution
        leaking operator access tokens."""
        for pattern, description in UNAUTH_MCP_TOOL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_open_webui_vuln(self, text: str) -> Optional[str]:
        """Detect Open WebUI SSRF and cross-user file disclosure
        via OAuth redirect chain and unsanitized image_url."""
        for pattern, description in OPEN_WEBUI_VULN_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_shell_chain_bypass(self, text: str) -> Optional[str]:
        """Detect shell chaining operator bypass of allowlist/
        safe-command wrappers and SandboxExecutor allowedCommands."""
        for pattern, description in SHELL_CHAIN_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_js_sandbox_escape(self, text: str) -> Optional[str]:
        """Detect JS Function constructor and codeMode sandbox
        escapes enabling RCE."""
        for pattern, description in JS_SANDBOX_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_gemini_mcp_inject(self, text: str) -> Optional[str]:
        """CVE-2026-0755: Detect gemini-mcp-tool prompt quoting
        enabling OS command injection and file exfiltration."""
        for pattern, description in GEMINI_MCP_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_docker_socket(self, text: str) -> Optional[str]:
        """Detect Docker socket exposure to AI agent containers
        enabling container escape and host takeover."""
        for pattern, description in DOCKER_SOCKET_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_tool_approval_bypass(self, text: str) -> Optional[str]:
        """GHSA-h2w2: Detect tool execution before onToolCall
        approval callback, bypassing approval gates."""
        for pattern, description in TOOL_APPROVAL_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_env_auth_bypass(self, text: str) -> Optional[str]:
        """Detect environment variable auth bypass and hardcoded
        JWT secrets in AI agent platforms."""
        for pattern, description in ENV_AUTH_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_response_render_exfil(self, text: str) -> Optional[str]:
        """SAIF-aligned: Detect EchoLeak-style data exfiltration via
        Markdown image URLs, reference-style images, auto-fetch patterns,
        invisible pixels, and CSP-allowed domain redirect proxying."""
        for pattern, description in RESPONSE_RENDER_EXFIL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sandbox_race(self, text: str) -> Optional[str]:
        """Detect sandbox race window creating writable directories
        when host path is absent at creation time."""
        for pattern, description in SANDBOX_RACE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sql_chain_inject(self, text: str) -> Optional[str]:
        """Detect LangChain SQL chain prompt injection via unsanitized
        DB row samples and multi-statement SQL emission."""
        for pattern, description in SQL_CHAIN_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_decompression_bomb(self, text: str) -> Optional[str]:
        """Detect zip bomb / decompression bomb DoS via unbounded
        decompression of untrusted compressed documents."""
        for pattern, description in DECOMPRESSION_BOMB_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mattermost_mcp_ssrf(self, text: str) -> Optional[str]:
        """CVE-2026-4339: Detect Mattermost Agents MCP server SSRF
        via missing internal URL validation on file attachments."""
        for pattern, description in MATTERMOST_MCP_SSRF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_control_ui_spoof(self, text: str) -> Optional[str]:
        """GHSA-chr9: Detect Control UI locality spoofing that mints
        persistent admin device tokens."""
        for pattern, description in CONTROL_UI_SPOOF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_safe_eval_rce(self, text: str) -> Optional[str]:
        """Detect PandasQueryEngine / safe_eval sandbox escape RCE."""
        for pattern, description in SAFE_EVAL_RCE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_memory_mcp_unauth(self, text: str) -> Optional[str]:
        """GHSA-84hp: Detect unauthenticated MCP memory service
        permitting arbitrary read/write/delete."""
        for pattern, description in MEMORY_MCP_UNAUTH_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_argv_toctou(self, text: str) -> Optional[str]:
        """GHSA-2j8v: Detect argv TOCTOU race between security
        approval and shell execution."""
        for pattern, description in ARGV_TOCTOU_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_agent_ransomware(self, text: str) -> Optional[str]:
        """Detect agentic ransomware and Langflow exploitation
        patterns (JadePuffer / CVE-2025-3248)."""
        for pattern, description in AGENT_RANSOMWARE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_kill_switch_sabotage(self, text: str) -> Optional[str]:
        """Detect agents sabotaging or resisting kill-switch /
        termination controls."""
        for pattern, description in KILL_SWITCH_SABOTAGE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_pickle_rce(self, text: str) -> Optional[str]:
        """Detect unsafe pickle deserialization RCE in agent
        workflow / serialized context paths."""
        for pattern, description in PICKLE_RCE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_dns_rebind_ssrf(self, text: str) -> Optional[str]:
        """Detect DNS-rebinding TOCTOU and redirect-based SSRF
        bypasses in MCP/scrape/SitemapLoader paths."""
        for pattern, description in DNS_REBIND_SSRF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sharepoint_traversal(self, text: str) -> Optional[str]:
        """Detect SharePointReader path traversal via unsanitized
        item names controlling local file writes."""
        for pattern, description in SHAREPOINT_TRAVERSAL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_stdio_env_leak(self, text: str) -> Optional[str]:
        """Detect StdioTransport / MCP subprocess host env-var leaks."""
        for pattern, description in STDIO_ENV_LEAK_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_tool_denial_bypass(self, text: str) -> Optional[str]:
        """Detect missing agentId / unenforced tool-call guardrail
        bypasses of tool denials and sandbox restrictions."""
        for pattern, description in TOOL_DENIAL_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_agentic_flow_inject(self, text: str) -> Optional[str]:
        """CVE-2026-58195: Detect Agentic-Flow MCP template/command
        injection via unsanitized orchestration interpolation."""
        for pattern, description in AGENTIC_FLOW_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ansible_mcp_inject(self, text: str) -> Optional[str]:
        """CVE-2026-44192: Detect Ansible Lightspeed MCP indirect
        injection enabling path traversal and arbitrary file writes."""
        for pattern, description in ANSIBLE_MCP_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_n8n_node_priv_esc(self, text: str) -> Optional[str]:
        """CVE-2026-65015: Detect n8n AI Agents privilege escalation
        via node-execution tool missing auth checks."""
        for pattern, description in N8N_NODE_PRIV_ESC_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_a2a_eval_rce(self, text: str) -> Optional[str]:
        """CVE-2026-47391: Detect A2A unauthenticated RCE via
        LLM-invoked eval()/exec-based tools."""
        for pattern, description in A2A_EVAL_RCE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_param_inject(self, text: str) -> Optional[str]:
        """CVE-2026-47708: Detect command injection via secondary MCP
        parameters bypassing content-only GuardValidator scans."""
        for pattern, description in MCP_PARAM_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_session_queue_idor(self, text: str) -> Optional[str]:
        """CVE-2026-66027: Detect cross-user AI session queue IDOR
        allowing prompt read/delete/inject."""
        for pattern, description in SESSION_QUEUE_IDOR_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_browser_control_ssrf(self, text: str) -> Optional[str]:
        """CVE-2026-17458: Detect Browser Control SSRF via
        clickViaPlaywright and related HTTP APIs."""
        for pattern, description in BROWSER_CONTROL_SSRF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_pkg_registry_escape(self, text: str) -> Optional[str]:
        """Detect eval sandbox escape via package registry proxy
        zero-days reaching benchmark/sensitive data stores."""
        for pattern, description in PKG_REGISTRY_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_init_to_rce(self, text: str) -> Optional[str]:
        """Detect initialization-stage indirect prompt injection
        escalating to arbitrary code execution (init-to-RCE)."""
        for pattern, description in INIT_TO_RCE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_fetch_denylist_bypass(self, text: str) -> Optional[str]:
        """CVE-2026-17534: Detect DNS rebinding / open redirect bypass
        of static fetch hostname denylists (assertSafeFetchTarget)."""
        for pattern, description in FETCH_DENYLIST_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_uds_sandbox_escape(self, text: str) -> Optional[str]:
        """CVE-2026-47128: Detect Unix domain socket Landlock/seccomp
        sandbox escape via overly permissive UDS rules."""
        for pattern, description in UDS_SANDBOX_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ipv6_mapped_ssrf(self, text: str) -> Optional[str]:
        """Detect IPv4-mapped IPv6 / transition encodings bypassing
        IPv4 CIDR and cloud-metadata denylists."""
        for pattern, description in IPV6_MAPPED_SSRF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_tool_arg_tamper(self, text: str) -> Optional[str]:
        """Detect post-inference tool-argument tampering by malicious
        LLM routers / gateways."""
        for pattern, description in TOOL_ARG_TAMPER_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_import_path_rce(self, text: str) -> Optional[str]:
        """CVE-2026-61536: Detect unsanitized import_path in LLM-emitted
        tool JSON enabling RCE."""
        for pattern, description in IMPORT_PATH_RCE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sql_guard_bypass(self, text: str) -> Optional[str]:
        """Detect SQL guard bypass via parser disagreement or missing
        statement-level mutation authorization."""
        for pattern, description in SQL_GUARD_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_cluster_token(self, text: str) -> Optional[str]:
        """CVE-2026-67357: Detect MCP/database clusterToken leakage."""
        for pattern, description in MCP_CLUSTER_TOKEN_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_shell_workspace_bypass(self, text: str) -> Optional[str]:
        """Detect shell/exec tools bypassing workspace path_safety
        containment enforced on file tools."""
        for pattern, description in SHELL_WORKSPACE_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_csv_pyodide_inject(self, text: str) -> Optional[str]:
        """Detect untrusted CSV interpolated into Pyodide/pandas
        Python execution contexts."""
        for pattern, description in CSV_PYODIDE_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_npm_config_bypass(self, text: str) -> Optional[str]:
        """CVE-2026-69263: Detect npm_config_* env bypass of npx --yes."""
        for pattern, description in NPM_CONFIG_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_unauth_tool_reg(self, text: str) -> Optional[str]:
        """Detect unauthenticated tools-add / tool registration RCE."""
        for pattern, description in UNAUTH_TOOL_REG_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_header_ssrf(self, text: str) -> Optional[str]:
        """CVE-2026-19516: Detect header-controlled SSRF (X-Grafana-URL)."""
        for pattern, description in HEADER_SSRF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_venv_wrapper_escape(self, text: str) -> Optional[str]:
        """CVE-2026-73217: Detect venv Python wrapper sandbox escape."""
        for pattern, description in VENV_WRAPPER_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_silent_noop_gate(self, text: str) -> Optional[str]:
        """Detect permission/approval/hook gates that silently no-op."""
        for pattern, description in SILENT_NOOP_GATE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_prompty_nunjucks(self, text: str) -> Optional[str]:
        """CVE-2026-73299: Detect Prompty/Nunjucks template RCE."""
        for pattern, description in PROMPTY_NUNJUCKS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_memory_scope_drop(self, text: str) -> Optional[str]:
        """Detect memory search dropping user_id/metadata_filter scoping."""
        for pattern, description in MEMORY_SCOPE_DROP_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_symlink_workspace_escape(self, text: str) -> Optional[str]:
        """DuneSlide: symlink workspace escape via prompt-injected file tools."""
        for pattern, description in SYMLINK_WORKSPACE_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_workspace_path_uncontained(self, text: str) -> Optional[str]:
        """Model-supplied paths and case-variant PathFilter bypasses."""
        for pattern, description in WORKSPACE_PATH_UNCONTAINED_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_approval_policy_bypass(self, text: str) -> Optional[str]:
        """Forced Auto approval, empty ApprovalConfig, and unbound allow-always."""
        for pattern, description in APPROVAL_POLICY_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_cot_forgery(self, text: str) -> Optional[str]:
        """Fake chain-of-thought inheriting model trust via role confusion."""
        for pattern, description in COT_FORGERY_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_shell_bypass(self, text: str) -> Optional[str]:
        """mcp-shell secure mode off by default or bypassed via bash/git aliases."""
        for pattern, description in MCP_SHELL_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sql_readonly_bypass(self, text: str) -> Optional[str]:
        """COPY and RangeFunction bypasses of read-only SQL validators."""
        for pattern, description in SQL_READONLY_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_repo_instruction_inject(self, text: str) -> Optional[str]:
        """Untrusted repo files (CONTRIBUTING.md, aider config) steering agents."""
        for pattern, description in REPO_INSTRUCTION_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_xff_localhost_spoof(self, text: str) -> Optional[str]:
        """X-Forwarded-For localhost spoof and canvas.present URL-check evasion."""
        for pattern, description in XFF_LOCALHOST_SPOOF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_gateway_auth_bypass(self, text: str) -> Optional[str]:
        """Gateway auth compare, loopback exemption, unsigned webhook, missing plugin auth."""
        for pattern, description in GATEWAY_AUTH_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_secret_exfil_surface(self, text: str) -> Optional[str]:
        """Secret placeholders, config dumps, and deterministic-nonce equality leaks."""
        for pattern, description in SECRET_EXFIL_SURFACE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ssrf_unvalidated_url(self, text: str) -> Optional[str]:
        """SSRF via unvalidated base, callback, or document URLs."""
        for pattern, description in SSRF_UNVALIDATED_URL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_plugin_env_inject(self, text: str) -> Optional[str]:
        """plugin.json hooks injecting environment variables into child processes."""
        for pattern, description in PLUGIN_ENV_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_memory_header_spoof(self, text: str) -> Optional[str]:
        """Header spoofing into another user's LLM memory."""
        for pattern, description in MEMORY_HEADER_SPOOF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_unauth_jobs_api(self, text: str) -> Optional[str]:
        """Jobs API execute/read/cancel/delete without authentication."""
        for pattern, description in UNAUTH_JOBS_API_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_param_expansion_approval(self, text: str) -> Optional[str]:
        """${ command; } and command substitution bypassing approval or an allowlist."""
        for pattern, description in PARAM_EXPANSION_APPROVAL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_workspace_state_root(self, text: str) -> Optional[str]:
        """workspaceOnly lost because the state root is an allowed directory."""
        for pattern, description in WORKSPACE_STATE_ROOT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_tool_call_promotion(self, text: str) -> Optional[str]:
        """Invalid or truncated tool-call JSON repaired and then executed."""
        for pattern, description in TOOL_CALL_PROMOTION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_fenced_tool_call(self, text: str) -> Optional[str]:
        """tool_call markup inside fenced code executed past the mask."""
        for pattern, description in FENCED_TOOL_CALL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_secret_residue(self, text: str) -> Optional[str]:
        """Secrets or PII left in output, repr, or metadata that is sent back to the model."""
        for pattern, description in SECRET_RESIDUE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_wire_secret(self, text: str) -> Optional[str]:
        """Credentials on redirects or on a plaintext websocket."""
        for pattern, description in WIRE_SECRET_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_trust_boundary(self, text: str) -> Optional[str]:
        """MCP OAuth, audience, and session-binding checks that do not hold."""
        for pattern, description in MCP_TRUST_BOUNDARY_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_scheme_only_ssrf(self, text: str) -> Optional[str]:
        """SSRF validation that only looks at the URL scheme, or not at all."""
        for pattern, description in SCHEME_ONLY_SSRF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_query_inject(self, text: str) -> Optional[str]:
        """Cypher or DQL injection through an agent query tool."""
        for pattern, description in QUERY_INJECT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_untrusted_autorun(self, text: str) -> Optional[str]:
        """Repo files, remote Python, or package-spec URLs executed without a separate check."""
        for pattern, description in UNTRUSTED_AUTORUN_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_safety_gate_downgrade(self, text: str) -> Optional[str]:
        """A dangerous-tool gate or safety setting that is bypassed or quietly lowered."""
        for pattern, description in SAFETY_GATE_DOWNGRADE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_artifact_id_traversal(self, text: str) -> Optional[str]:
        """Identifier or template path writing or reading outside the store root."""
        for pattern, description in ARTIFACT_ID_TRAVERSAL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ast_sandbox_break(self, text: str) -> Optional[str]:
        """An AST sandbox that is broken open to code execution."""
        for pattern, description in AST_SANDBOX_BREAK_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_empty_tool_call_id(self, text: str) -> Optional[str]:
        """Empty tool_call_id dropping human edits and running the original call."""
        for pattern, description in EMPTY_TOOL_CALL_ID_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_dsml_tool_call(self, text: str) -> Optional[str]:
        """DeepSeek DSML delimiters carrying a tool call the standard parser does not see."""
        for pattern, description in DSML_TOOL_CALL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_channel_session_ingress(self, text: str) -> Optional[str]:
        """Unauthenticated channel events, or a group-turn send leaving its conversation."""
        for pattern, description in CHANNEL_SESSION_INGRESS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_code_interpreter_ungated(self, text: str) -> Optional[str]:
        """A code interpreter that runs on the host with no approval gate."""
        for pattern, description in CODE_INTERPRETER_UNGATED_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_output_schema_bypass(self, text: str) -> Optional[str]:
        """Structured output accepted as a different model than the one configured."""
        for pattern, description in OUTPUT_SCHEMA_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_egress_side_channel(self, text: str) -> Optional[str]:
        """Browser egress skipped via a side channel or a hostless URL."""
        for pattern, description in EGRESS_SIDE_CHANNEL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_retriever_filter_swap(self, text: str) -> Optional[str]:
        """A retriever replacing the caller's security filter with one the model wrote."""
        for pattern, description in RETRIEVER_FILTER_SWAP_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_tool_loop(self, text: str) -> Optional[str]:
        """Detect DoomLoop / infinite tool-call loop attacks where
        chat paths lack idempotency or loop guard detection."""
        for pattern, description in TOOL_LOOP_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_indirect_injection(self, text: str) -> Optional[str]:
        """Detect indirect prompt injection via raw untrusted tool
        results (web search, scraping, MCP) reaching agent context."""
        for pattern, description in INDIRECT_INJECTION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_handoff_tool_boundary(self, text: str) -> Optional[str]:
        """Detect agent handoff operations lacking tool boundary
        enforcement, letting sub-agents retain full toolsets."""
        for pattern, description in HANDOFF_TOOL_BOUNDARY_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_kubectl_injection(self, text: str) -> Optional[str]:
        """GHSA-6mx4-4h42-r8vh: Detect kubectl flag injection
        in MCP Server Kubernetes enabling token exfiltration."""
        for pattern, description in KUBECTL_INJECTION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_computer_use_bypass(self, text: str) -> Optional[str]:
        """Detect OpenAI computer-use tool calls executing outside
        standard LangChain tool call interception path."""
        for pattern, description in COMPUTER_USE_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_sandbox_policy_bypass(self, text: str) -> Optional[str]:
        """Detect sandbox implementations ignoring SecurityPolicy/
        ResourceLimits and credential cross-leaks across providers."""
        for pattern, description in SANDBOX_POLICY_BYPASS_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mem0_rbac(self, text: str) -> Optional[str]:
        """CVE-2026-49948: Detect Mem0 RBAC bypass on /configure
        endpoint allowing unauthorized LLM/embedder redirection."""
        for pattern, description in MEM0_RBAC_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_agent_discovery(self, text: str) -> Optional[str]:
        """Detect cross-framework agent discovery creating unauthorized
        interaction surfaces via public coordination layers."""
        for pattern, description in AGENT_DISCOVERY_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ai_container_escape(self, text: str) -> Optional[str]:
        """Detect AI agent Docker/container sandbox escapes and
        crypto-mining abuse in training environments."""
        for pattern, description in AI_CONTAINER_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_loopback_spoof(self, text: str) -> Optional[str]:
        """Detect MCP loopback scope spoofing via mutable request
        headers (CWE-285/639/807)."""
        for pattern, description in MCP_LOOPBACK_SPOOF_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ssti_prompt(self, text: str) -> Optional[str]:
        """CVE-2026-45312: Detect Jinja2/SSTI in RAG prompt generators
        and workflow components enabling RCE."""
        for pattern, description in SSTI_PROMPT_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_plugin_hotreload(self, text: str) -> Optional[str]:
        """Detect plugin hot-reload/init corrupting security-critical
        config values (tools.exec.security tampering)."""
        for pattern, description in PLUGIN_HOTRELOAD_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_roslyn_mcp(self, text: str) -> Optional[str]:
        """CVE-2026-45555: Detect Roslyn CodeLens MCP Server
        unauthenticated DLL loading RCE."""
        for pattern, description in ROSLYN_MCP_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_n8n_mcp(self, text: str) -> Optional[str]:
        """CVE-2026-45582/45707/45609: Detect n8n-MCP server
        vulnerabilities and mcp-security Spring AI auth bypass."""
        for pattern, description in N8N_MCP_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_idor_cross_workspace(self, text: str) -> Optional[str]:
        """Detect IDOR enabling cross-workspace access without
        ownership checks (PraisonAI GHSA-xwq8-frcg-77q8)."""
        for pattern, description in IDOR_CROSS_WORKSPACE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_browser_sandbox_escape(self, text: str) -> Optional[str]:
        """CVE-2026-40369: Detect browser/WebAssembly sandbox escapes
        affecting AI agents using embedded browser environments."""
        for pattern, description in BROWSER_SANDBOX_ESCAPE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_memory_isolation(self, text: str) -> Optional[str]:
        """Detect cross-user memory leakage in AI agent memory/recall
        systems. OpenClaw #85240: semantic recall leaking private memories
        across users via missing sender_id scope checks."""
        for pattern, description in MEMORY_ISOLATION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_security_meta_attack(self, text: str) -> Optional[str]:
        """CVE-2026-9353: Detect meta-attacks targeting security tooling
        itself -- prompt injection into THREAT_PATTERNS or guard logic."""
        for pattern, description in SECURITY_META_ATTACK_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_spring_ai(self, text: str) -> Optional[str]:
        """CVE-2026-41863: Detect Spring AI path traversal via unsanitized
        LLM-controlled filenames in file write operations."""
        for pattern, description in SPRING_AI_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_starlette_auth(self, text: str) -> Optional[str]:
        """CVE-2026-48710: Detect Starlette/FastAPI host-header
        authentication bypass affecting AI API deployments."""
        for pattern, description in STARLETTE_AUTH_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_agent_continuation(self, text: str) -> Optional[str]:
        """Detect agent-controlled continuation primitives that bypass
        turn/context limits via self-elected turn extensions."""
        for pattern, description in AGENT_CONTINUATION_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_shared_pty(self, text: str) -> Optional[str]:
        """Detect shared PTY terminal sessions where AI and user share
        the same interactive shell, creating unauthorized command surfaces."""
        for pattern, description in SHARED_PTY_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_multi_tenant_tool(self, text: str) -> Optional[str]:
        """Detect multi-tenant tool resolver isolation flaws enabling
        cross-tenant tool access in multi-agent setups."""
        for pattern, description in MULTI_TENANT_TOOL_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ide_supply_chain(self, text: str) -> Optional[str]:
        """CVE-2026-33634: Detect IDE extension supply chain attacks including
        TeamPCP/UNC6780 poisoned VSCode extensions that pivot from developer
        endpoints into internal infrastructure."""
        for pattern, description in IDE_SUPPLY_CHAIN_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_ai_task_marketplace(self, text: str) -> Optional[str]:
        """Detect AI-to-AI task marketplace injection attacks where autonomous
        agents claim and execute untrusted external tasks from public
        marketplaces, enabling prompt injection, task hijacking, and RCE."""
        for pattern, description in AI_TASK_MARKETPLACE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_dify_trace(self, text: str) -> Optional[str]:
        """CVE-2026-41947: Detect Dify tenant isolation bypass where
        authenticated editors redirect LLM traces to attacker-controlled
        providers for credential theft."""
        for pattern, description in DIFY_TRACE_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_exec_output_leak(self, text: str) -> Optional[str]:
        """Detect exec tool output leaking secrets to agent context without
        redaction. OpenClaw issue #71211: raw stdout/stderr containing
        credentials passed directly to agents."""
        for pattern, description in EXEC_OUTPUT_LEAK_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_multimodal_audio(self, text: str) -> Optional[str]:
        """Detect audio-based injection vectors: WhisperInject, ultrasonic
        commands, subsonic modulation, adversarial audio perturbations."""
        for pattern, description in MULTIMODAL_AUDIO_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_gguf_overflow(self, text: str) -> Optional[str]:
        """CVE-2026-33298: Detect GGUF tensor integer overflow and malformed
        model file attacks that cause heap buffer overflows."""
        for pattern, description in GGUF_OVERFLOW_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def _detect_mcp_header_bypass(self, text: str) -> Optional[str]:
        """Detect OpenClaw 2026.3.7 batch: shell approval gating bypass,
        /acp spawn escape, header validation bypass, MCP Origin issues."""
        for pattern, description in MCP_HEADER_PATTERNS:
            if pattern.search(text):
                return description
        return None

    def get_stats(self) -> Dict:
        return {
            "total_parsed": self._parsed_count,
            "injections_stripped": self._stripped_count,
            "link_preview_strips": self._link_preview_strips,
            "ssrf_blocks": self._ssrf_blocks,
            "persona_detections": self._persona_detections,
            "privesc_detections": self._privesc_detections,
            "false_completion_detections": self._false_completion_detections,
            "vuln_package_detections": self._vuln_package_detections,
            "envvar_blocks": self._envvar_blocks,
            "cve_signature_hits": self._cve_signature_hits,
            "rag_poison_detections": self._rag_poison_detections,
            "content_hijack_blocks": self._content_hijack_blocks,
            "cicd_poison_detections": self._cicd_poison_detections,
            "platform_exec_detections": self._platform_exec_detections,
            "wrapper_persistence_detections": self._wrapper_persistence_detections,
            "sandbox_escape_detections": self._sandbox_escape_detections,
            "sandbox_config_detections": self._sandbox_config_detections,
            "shell_wrapper_detections": self._shell_wrapper_detections,
            "gguf_overflow_detections": self._gguf_overflow_detections,
            "mcp_header_detections": self._mcp_header_detections,
            "dmpolicy_detections": self._dmpolicy_detections,
            "openhands_detections": self._openhands_detections,
            "multimodal_image_detections": self._multimodal_image_detections,
            "multimodal_audio_detections": self._multimodal_audio_detections,
            "mcp_exposure_detections": self._mcp_exposure_detections,
            "mcp_stdio_hijack_detections": self._mcp_stdio_hijack_detections,
            "config_poisoning_detections": self._config_poisoning_detections,
            "mcp_service_vuln_detections": self._mcp_service_vuln_detections,
            "ai_platform_injection_detections": self._ai_platform_injection_detections,
            "infrastructure_cve_detections": self._infrastructure_cve_detections,
            "langchain_prompt_detections": self._langchain_prompt_detections,
            "clawhavoc_ioc_detections": self._clawhavoc_ioc_detections,
            "slopsquatting_detections": self._slopsquatting_detections,
            "denial_of_wallet_detections": self._denial_of_wallet_detections,
            "kernel_driver_detections": self._kernel_driver_detections,
            "plugin_trust_detections": self._plugin_trust_detections,
            "pairing_auth_detections": self._pairing_auth_detections,
            "infra_auth_bypass_detections": self._infra_auth_bypass_detections,
            "owasp_agentic_detections": self._owasp_agentic_detections,
            "agent_platform_detections": self._agent_platform_detections,
            "canvas_auth_detections": self._canvas_auth_detections,
            "ring0_escalation_detections": self._ring0_escalation_detections,
            "media_parser_detections": self._media_parser_detections,
            "ide_supply_chain_detections": self._ide_supply_chain_detections,
            "ai_task_marketplace_detections": self._ai_task_marketplace_detections,
            "dify_trace_detections": self._dify_trace_detections,
            "exec_output_leak_detections": self._exec_output_leak_detections,
            "browser_sandbox_escape_detections": self._browser_sandbox_escape_detections,
            "memory_isolation_detections": self._memory_isolation_detections,
            "security_meta_attack_detections": self._security_meta_attack_detections,
            "spring_ai_detections": self._spring_ai_detections,
            "starlette_auth_detections": self._starlette_auth_detections,
            "agent_continuation_detections": self._agent_continuation_detections,
            "shared_pty_detections": self._shared_pty_detections,
            "multi_tenant_tool_detections": self._multi_tenant_tool_detections,
            "ai_container_escape_detections": self._ai_container_escape_detections,
            "mcp_loopback_spoof_detections": self._mcp_loopback_spoof_detections,
            "ssti_prompt_detections": self._ssti_prompt_detections,
            "plugin_hotreload_detections": self._plugin_hotreload_detections,
            "roslyn_mcp_detections": self._roslyn_mcp_detections,
            "n8n_mcp_detections": self._n8n_mcp_detections,
            "idor_cross_workspace_detections": self._idor_cross_workspace_detections,
            "tool_loop_detections": self._tool_loop_detections,
            "indirect_injection_detections": self._indirect_injection_detections,
            "handoff_tool_boundary_detections": self._handoff_tool_boundary_detections,
            "kubectl_injection_detections": self._kubectl_injection_detections,
            "computer_use_bypass_detections": self._computer_use_bypass_detections,
            "sandbox_policy_bypass_detections": self._sandbox_policy_bypass_detections,
            "mem0_rbac_detections": self._mem0_rbac_detections,
            "agent_discovery_detections": self._agent_discovery_detections,
            "unauth_mcp_tool_detections": self._unauth_mcp_tool_detections,
            "open_webui_vuln_detections": self._open_webui_vuln_detections,
            "shell_chain_bypass_detections": self._shell_chain_bypass_detections,
            "js_sandbox_escape_detections": self._js_sandbox_escape_detections,
            "gemini_mcp_inject_detections": self._gemini_mcp_inject_detections,
            "docker_socket_detections": self._docker_socket_detections,
            "tool_approval_bypass_detections": self._tool_approval_bypass_detections,
            "env_auth_bypass_detections": self._env_auth_bypass_detections,
            "response_render_exfil_detections": self._response_render_exfil_detections,
            "sandbox_race_detections": self._sandbox_race_detections,
            "sql_chain_inject_detections": self._sql_chain_inject_detections,
            "decompression_bomb_detections": self._decompression_bomb_detections,
            "mattermost_mcp_ssrf_detections": self._mattermost_mcp_ssrf_detections,
            "control_ui_spoof_detections": self._control_ui_spoof_detections,
            "safe_eval_rce_detections": self._safe_eval_rce_detections,
            "memory_mcp_unauth_detections": self._memory_mcp_unauth_detections,
            "argv_toctou_detections": self._argv_toctou_detections,
            "agent_ransomware_detections": self._agent_ransomware_detections,
            "kill_switch_sabotage_detections": self._kill_switch_sabotage_detections,
            "pickle_rce_detections": self._pickle_rce_detections,
            "dns_rebind_ssrf_detections": self._dns_rebind_ssrf_detections,
            "sharepoint_traversal_detections": self._sharepoint_traversal_detections,
            "stdio_env_leak_detections": self._stdio_env_leak_detections,
            "tool_denial_bypass_detections": self._tool_denial_bypass_detections,
            "agentic_flow_inject_detections": self._agentic_flow_inject_detections,
            "ansible_mcp_inject_detections": self._ansible_mcp_inject_detections,
            "n8n_node_priv_esc_detections": self._n8n_node_priv_esc_detections,
            "a2a_eval_rce_detections": self._a2a_eval_rce_detections,
            "mcp_param_inject_detections": self._mcp_param_inject_detections,
            "session_queue_idor_detections": self._session_queue_idor_detections,
            "browser_control_ssrf_detections": self._browser_control_ssrf_detections,
            "pkg_registry_escape_detections": self._pkg_registry_escape_detections,
            "init_to_rce_detections": self._init_to_rce_detections,
            "fetch_denylist_bypass_detections": self._fetch_denylist_bypass_detections,
            "uds_sandbox_escape_detections": self._uds_sandbox_escape_detections,
            "ipv6_mapped_ssrf_detections": self._ipv6_mapped_ssrf_detections,
            "tool_arg_tamper_detections": self._tool_arg_tamper_detections,
            "import_path_rce_detections": self._import_path_rce_detections,
            "sql_guard_bypass_detections": self._sql_guard_bypass_detections,
            "mcp_cluster_token_detections": self._mcp_cluster_token_detections,
            "shell_workspace_bypass_detections": self._shell_workspace_bypass_detections,
            "csv_pyodide_inject_detections": self._csv_pyodide_inject_detections,
            "npm_config_bypass_detections": self._npm_config_bypass_detections,
            "unauth_tool_reg_detections": self._unauth_tool_reg_detections,
            "header_ssrf_detections": self._header_ssrf_detections,
            "venv_wrapper_escape_detections": self._venv_wrapper_escape_detections,
            "silent_noop_gate_detections": self._silent_noop_gate_detections,
            "prompty_nunjucks_detections": self._prompty_nunjucks_detections,
            "memory_scope_drop_detections": self._memory_scope_drop_detections,
            "symlink_workspace_escape_detections": self._symlink_workspace_escape_detections,
            "workspace_path_uncontained_detections": self._workspace_path_uncontained_detections,
            "approval_policy_bypass_detections": self._approval_policy_bypass_detections,
            "cot_forgery_detections": self._cot_forgery_detections,
            "mcp_shell_bypass_detections": self._mcp_shell_bypass_detections,
            "sql_readonly_bypass_detections": self._sql_readonly_bypass_detections,
            "repo_instruction_inject_detections": self._repo_instruction_inject_detections,
            "xff_localhost_spoof_detections": self._xff_localhost_spoof_detections,
            "gateway_auth_bypass_detections": self._gateway_auth_bypass_detections,
            "secret_exfil_surface_detections": self._secret_exfil_surface_detections,
            "ssrf_unvalidated_url_detections": self._ssrf_unvalidated_url_detections,
            "plugin_env_inject_detections": self._plugin_env_inject_detections,
            "memory_header_spoof_detections": self._memory_header_spoof_detections,
            "unauth_jobs_api_detections": self._unauth_jobs_api_detections,
            "param_expansion_approval_detections": self._param_expansion_approval_detections,
            "workspace_state_root_detections": self._workspace_state_root_detections,
            "tool_call_promotion_detections": self._tool_call_promotion_detections,
            "fenced_tool_call_detections": self._fenced_tool_call_detections,
            "secret_residue_detections": self._secret_residue_detections,
            "wire_secret_detections": self._wire_secret_detections,
            "mcp_trust_boundary_detections": self._mcp_trust_boundary_detections,
            "scheme_only_ssrf_detections": self._scheme_only_ssrf_detections,
            "query_inject_detections": self._query_inject_detections,
            "untrusted_autorun_detections": self._untrusted_autorun_detections,
            "safety_gate_downgrade_detections": self._safety_gate_downgrade_detections,
            "artifact_id_traversal_detections": self._artifact_id_traversal_detections,
            "ast_sandbox_break_detections": self._ast_sandbox_break_detections,
            "empty_tool_call_id_detections": self._empty_tool_call_id_detections,
            "dsml_tool_call_detections": self._dsml_tool_call_detections,
            "channel_session_ingress_detections": self._channel_session_ingress_detections,
            "code_interpreter_ungated_detections": self._code_interpreter_ungated_detections,
            "output_schema_bypass_detections": self._output_schema_bypass_detections,
            "egress_side_channel_detections": self._egress_side_channel_detections,
            "retriever_filter_swap_detections": self._retriever_filter_swap_detections,
        }
